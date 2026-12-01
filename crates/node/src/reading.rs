//! Reading a group's logs of commits strictly in order, each epoch's from the commit that moved the group to it.
//! Before applying a commit that deletes prior-epoch keys, `cleared()` runs a strictly non-blocking single-URL
//! `EvictPull` (and waits for own pending outbox rows of the evicting epoch within the same bound: `<= 30 s` on
//! `has_removals || self_removed || carrier_changed || evicting_url != current_url || fast_commit_pending`, `<= 5 m`
//! on normal commits with shared `catchup_since` across consecutive failing commits and backoff wakeups via
//! `next_open_wait(url)`). Applying a commit runs deterministic `Lost` detection on `e_evicted = ending.checked_sub(1)`,
//! updates memberships & consensus-bound single carrier keys, evicts stale outbox rows with `Event::SendFailed`, wakes
//! child subgroups on removals or `carrier_changed`, and bumps `Intro.shown`/`Intro.version` at head so silent readers
//! stay fresh in `last_seen`.

use std::collections::{BTreeMap, HashSet};

use anyhow::{Context, Result};
use lmk_core::group::{self as core, Verdict};
use lmk_proto::Bytes;
use lmk_proto::clock::corrected;
use lmk_proto::peer::{Admitted, Seqs};
use lmk_proto::ranges::Ranges;
use lmk_proto::sf::SF_TTL_SECS;

use crate::admission::{AdmittingKey, admitting_key};
use crate::carrier::peer::ensure_epoch_keys_in;
use crate::carrier::{CarrierOp, EvictTarget, jitter_ms};
use crate::held::Author;
use crate::{Event, Inner, Lost, LostOf, Member, State, Work, put, reload_or_abort, resolve_savepoint};

/// Extra margin beyond the dropbox's 7-day TTL before skipping `EvictPull` on stale offline runs (8 days total).
/// Applies ONLY to `ep < current` (NEVER skips `current` on `has_removals`).
const EVICT_TTL_SKIP_MS: u64 = (SF_TTL_SECS + 86_400) * 1000;
/// Bounded offline wait when a commit removes members, changes carrier, evicts a different URL, or an explicit admin
/// removal/failover commit is pending (`30 s`).
pub(crate) const EVICT_WAIT_FAST_MS: u64 = 30_000;
/// Bounded offline wait on normal commits (`5 m`).
pub(crate) const EVICT_WAIT_NORMAL_MS: u64 = 5 * 60 * 1000;
/// Fallback retry ladder when `EvictPull` fails while breaker is not yet `Open` (`1s -> 2s -> 5s -> 15s -> 30s`).
const EVICT_RETRY_BACKOFF_MS: [u64; 5] = [1_000, 2_000, 5_000, 15_000, 30_000];

/// Per-epoch outcome from one async single-URL `EvictPull`.
pub(crate) struct EvictOutcome {
    pub(crate) epoch: u64,
    pub(crate) ok: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ArmOutcome {
    TimedOut,
    Emit,
    AlreadyInFlight,
    WaitingBackoff,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum EvictGate {
    #[default]
    Idle,
    Waiting {
        since: u64,
        limit: u64,
        in_flight: Option<u64>,
        retry_at: Option<u64>,
        retry_step: u32,
    },
}

/// Group-scoped single-URL `EvictPull` state machine: tracks whether commit application is waiting on an async
/// dropbox drain or own evicting-epoch outbox rows, active `final_seqs` for pre-removal drain, which epochs have
/// already drained, and the shared offline catch-up wait bound across consecutive failing commits.
#[derive(Default)]
pub(crate) struct Evict {
    gate: EvictGate,
    /// Shared offline wait start across consecutive failing commits regardless of failure kind (`Open`, `HalfOpen`,
    /// `429`, `5xx`, transport). Factored into `deadline()` and `timed_out()`, and deliberately NOT cleared on `apply`.
    catchup_since: Option<u64>,
    /// Epochs whose single-URL dropbox has already been drained by `EvictPull`.
    drained: HashSet<u64>,
    /// Per-removed-member `final_seq` bounds enforced during pre-removal drain for the currently waiting commit.
    active_final_seqs: BTreeMap<Bytes, u64>,
}

impl Evict {
    pub(crate) fn is_waiting(&self) -> bool {
        matches!(self.gate, EvictGate::Waiting { .. })
    }

    pub(crate) fn clear_gate(&mut self) {
        self.gate = EvictGate::Idle;
        self.active_final_seqs.clear();
    }

    pub(crate) fn clear_catchup(&mut self) {
        self.catchup_since = None;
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

    pub(crate) fn is_drained(&self, epoch: u64) -> bool {
        self.drained.contains(&epoch)
    }

    /// Arms or refreshes the `EvictPull` wait gate for `position`. Shares `catchup_since` across consecutive failing
    /// commits regardless of failure kind and honors backoff `retry_at` to avoid 1 Hz polling storms.
    pub(crate) fn arm(&mut self, now: u64, limit: u64, position: u64, has_pull_targets: bool) -> ArmOutcome {
        let (since, prev_in_flight, retry_at, retry_step) = match self.gate {
            EvictGate::Idle => (now, None, None, 0),
            EvictGate::Waiting { since, in_flight, retry_at, retry_step, .. } => {
                (since, in_flight, retry_at, retry_step)
            }
        };
        let catchup_since = *self.catchup_since.get_or_insert(now);
        let start = catchup_since.min(since);
        if now.saturating_sub(start) >= limit {
            self.gate = EvictGate::Idle;
            return ArmOutcome::TimedOut;
        }
        if prev_in_flight == Some(position) {
            self.gate = EvictGate::Waiting { since, limit, in_flight: prev_in_flight, retry_at, retry_step };
            return ArmOutcome::AlreadyInFlight;
        }
        if !has_pull_targets {
            // Waiting solely for own pending outbox rows of the evicting epoch: wake on outbox retire or deadline.
            self.gate = EvictGate::Waiting { since, limit, in_flight: None, retry_at: None, retry_step };
            return ArmOutcome::WaitingBackoff;
        }
        if let Some(at) = retry_at
            && now < at
        {
            self.gate = EvictGate::Waiting { since, limit, in_flight: None, retry_at: Some(at), retry_step };
            return ArmOutcome::WaitingBackoff;
        }
        self.gate = EvictGate::Waiting { since, limit, in_flight: Some(position), retry_at: None, retry_step };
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

    /// Merges per-epoch outcomes from a completed `EvictPull` and clears `catchup_since` if any pull succeeded.
    /// Returns `true` iff at least one epoch became drained.
    pub(crate) fn merge_outcomes(&mut self, outcomes: Vec<EvictOutcome>, any_server_ok: bool) -> bool {
        if any_server_ok {
            self.catchup_since = None;
            self.clear_retry_backoff();
        }
        let mut any_epoch_drained = false;
        for outcome in outcomes {
            if outcome.ok {
                self.drained.insert(outcome.epoch);
                any_epoch_drained = true;
            }
        }
        any_epoch_drained
    }

    /// Resets the per-commit gate and retires drained history strictly older than `ending`.
    /// Deliberately preserves `catchup_since` across commits (shared across consecutive failing commits).
    pub(crate) fn on_epoch_applied(&mut self, ending: u64) {
        self.gate = EvictGate::Idle;
        self.active_final_seqs.clear();
        self.drained.retain(|&ep| ep >= ending);
    }

    /// Absolute wait deadline factoring in shared `catchup_since`.
    pub(crate) fn deadline(&self) -> Option<u64> {
        match self.gate {
            EvictGate::Waiting { since, limit, .. } if limit > 0 => {
                let start = self.catchup_since.map_or(since, |c| c.min(since));
                Some(start.saturating_add(limit))
            }
            _ => None,
        }
    }

    /// Returns `true` iff the shared catch-up / commit wait deadline has elapsed at `now_ms`.
    pub(crate) fn timed_out(&self, now_ms: u64) -> bool {
        self.deadline().is_some_and(|d| now_ms >= d)
    }

    /// Next poll wakeup (strictly backoff/deadline driven — zero 1 Hz polling storm).
    pub(crate) fn next_wakeup(&self) -> Option<u64> {
        match self.gate {
            EvictGate::Idle => None,
            EvictGate::Waiting { in_flight: Some(_), .. } => self.deadline(),
            EvictGate::Waiting { in_flight: None, retry_at, .. } => match (retry_at, self.deadline()) {
                (Some(r), Some(d)) => Some(r.min(d)),
                (Some(r), None) => Some(r),
                (None, d) => d,
            },
        }
    }

    /// Whether `poll_group` should invoke `advance()` right now for this waiting gate.
    pub(crate) fn should_poll_advance(&self, now_ms: u64) -> bool {
        match self.gate {
            EvictGate::Idle => false,
            EvictGate::Waiting { in_flight: Some(_), .. } => self.timed_out(now_ms),
            EvictGate::Waiting { in_flight: None, retry_at, .. } => {
                self.timed_out(now_ms) || retry_at.is_some_and(|r| now_ms >= r)
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn mark_drained(&mut self, epoch: u64) {
        self.drained.insert(epoch);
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
        let mut did_advance = false;
        while let Some(g) = st.groups.get(gid)
            && g.mls.active()
            && g.rec.position < st.held_to(gid)?
        {
            let position = g.rec.position + 1;
            let entry = st.group_entry(gid, position)?.context("a stored entry is missing")?;
            if !self.judge(st, gid, position, &entry)? {
                break;
            }
            did_advance = true;
        }
        if st.groups.contains_key(gid) {
            st.save(gid)?;
            if st.at_head(gid) {
                if let Some(g) = st.groups.get_mut(gid)
                    && !g.evict.is_waiting()
                    && g.carrier_healthy
                {
                    g.evict.clear_catchup();
                }
                if did_advance && st.group(gid)?.mls.active() {
                    // Silent-reader presence: bump `Intro.shown` + `Intro.version` on epoch advance so active silent
                    // readers stay fresh in peers' `last_seen` / `members` / `groups.recent` without `Control::Present`.
                    st.present(gid)?;
                }
                st.carrier_out.push(CarrierOp::SyncSubscriptions);
                self.work.send(Work::Duties(gid.to_vec())).ok();
            }
        }
        self.advanced.notify_waiters();
        Ok(())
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
            Verdict::Commit { has_removals, self_removed, carrier_changed, final_seqs } => {
                return self.apply(st, gid, position, entry, has_removals, self_removed, carrier_changed, final_seqs);
            }
        }
        st.group_mut(gid)?.rec.position = position;
        Ok(true)
    }

    /// Strictly non-blocking single-URL `EvictPull` + own-outbox gate inside a synchronous `Step`.
    ///
    /// - Skips immediately (`Ok(true)`) if `e == 0 && !has_removals`, or all candidate epochs are drained/TTL-skipped
    ///   (8-day TTL skip applies ONLY to `ep < current`, NEVER skips `current` on `has_removals`) AND have no pending
    ///   own outbox rows.
    /// - Enforces `EVICT_WAIT_FAST_MS = 30 s` when `has_removals || self_removed || carrier_changed || evicting_url !=
    ///   current_url || fast_commit_pending`, and `EVICT_WAIT_NORMAL_MS = 5 m` otherwise, sharing `catchup_since`
    ///   across consecutive failing commits.
    /// - Enforces `final_seqs` during pre-removal drain.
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
        let now = st.tick();
        if has_removals {
            st.group_mut(gid)?.evict.set_final_seqs(final_seqs);
        }
        let epoch = st.group(gid)?.mls.epoch();
        if epoch == 0 && !has_removals {
            st.group_mut(gid)?.evict.clear_gate();
            return Ok(true);
        }
        let prior = epoch.saturating_sub(1);
        // Open any already-buffered unopened ciphertexts within window before checking drain/evict status.
        self.open_all(st, gid, prior, false)?;
        if has_removals {
            self.open_all(st, gid, epoch, false)?;
        }
        self.deliver_ready(st, gid)?;

        let candidate_epochs: Vec<u64> = if has_removals {
            if epoch == 0 { vec![0] } else { vec![epoch - 1, epoch] }
        } else {
            vec![epoch - 1]
        };

        let (current_url, stale_prior) = {
            let g = st.group(gid)?;
            let stale_prior = g.rec.prev_epoch_ended_at > 0
                && corrected().saturating_sub(g.rec.prev_epoch_ended_at) > EVICT_TTL_SKIP_MS;
            (g.mls.carrier().to_owned(), stale_prior)
        };

        let mut targets = Vec::new();
        let mut own_outbox_urls: Vec<String> = Vec::new();
        for &ep in &candidate_epochs {
            // 8-day TTL skip applies ONLY to `ep < current` (never skips `current` on `has_removals`).
            if ep < epoch && stale_prior {
                continue;
            }
            if !st.group(gid)?.evict.is_drained(ep)
                && let Some(ec) = st.group(gid)?.epochs.get(&ep)
            {
                targets.push(EvictTarget {
                    epoch: ep,
                    tag: ec.keys.tag,
                    outer_aead_key: ec.keys.outer_aead_key,
                    carrier_url: ec.carrier_url.clone(),
                });
            }
            // Wait within the same bound for this node's own pending outbox rows of `ep` before evicting `ep`,
            // unless we are being removed or still catching up on startup before verifying `/heads`.
            if !self_removed && st.group(gid)?.initial_head_checked && st.has_outbox_for_epoch(gid, ep)? {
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
        let fast_commit = self.has_fast_commit_pending(gid);
        let limit = if has_removals || self_removed || carrier_changed || evicting_url_differs || fast_commit {
            EVICT_WAIT_FAST_MS
        } else {
            EVICT_WAIT_NORMAL_MS
        };

        // Ensure outbox workers are active for any pending own outbox rows blocking eviction.
        for u in &own_outbox_urls {
            st.carrier_out.push(CarrierOp::EnsureOutboxWorker {
                gid: gid.to_vec(),
                carrier_url: u.clone(),
            });
        }

        let has_pull_targets = !targets.is_empty();
        let g = st.group_mut(gid)?;
        match g.evict.arm(now, limit, position, has_pull_targets) {
            ArmOutcome::TimedOut => {
                tracing::debug!(
                    "EvictPull wait bound ({limit} ms) elapsed at position {position} (has_removals={has_removals}, carrier_changed={carrier_changed}, url_differs={evicting_url_differs}, fast_commit={fast_commit}); proceeding"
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
    }

    /// Applies the commit at `position`, unless it waits on async `EvictPull` or own evicting-epoch outbox; false if
    /// it waits or removed this session.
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
        final_seqs: Vec<(Bytes, u64)>,
    ) -> Result<bool> {
        if !self.cleared(st, gid, position, has_removals, self_removed, carrier_changed, &final_seqs)? {
            return Ok(false);
        }
        let now = st.tick();
        let ending = st.group(gid)?.mls.epoch();
        let prev_carrier = st.group(gid)?.mls.carrier().to_owned();
        let ending_log_id = st.group(gid)?.rec.log.0.clone();
        let ending_head = st.logs.get(&ending_log_id).and_then(|l| l.head.clone());

        // Non-destructive pre-savepoint quiescence drain while evicted epoch's MLS keys are STILL alive:
        // on `0 -> 1`, `ending.checked_sub(1)` is `None` (no epoch evicted).
        if let Some(e_evicted) = ending.checked_sub(1) {
            self.drain_evicting_epoch(st, gid, e_evicted)?;
        }
        if has_removals {
            self.open_all(st, gid, ending, false)?;
        }
        self.deliver_ready(st, gid)?;
        st.save(gid)?;

        // Wrap `mls.apply` + `ensure_epoch_keys` (and pruning `< e-1`) inside a SQLite savepoint so `Step::drop`
        // can NEVER commit a half-applied epoch if key derivation or storage fails.
        let sp = st.provider.begin_savepoint()?;
        let applied_res = (|| -> Result<(Vec<u8>, core::Applied, bool)> {
            let (inner, applied) = {
                let g = st.groups.get_mut(gid).unwrap();
                let inner = g.mls.open_entry(&st.provider, entry)?;
                let applied = g.mls.apply(&st.provider, entry)?;
                (inner, applied)
            };
            let scrubbed = if !applied.gone {
                ensure_epoch_keys_in(&st.provider, &mut st.groups, gid)?.1
            } else {
                false
            };
            Ok((inner, applied, scrubbed))
        })();
        let (inner, mut applied, scrubbed) = match resolve_savepoint(sp, "applying a commit", applied_res) {
            Ok(tuple) => tuple,
            Err(err) => {
                reload_or_abort(
                    "reloading group state after apply rollback",
                    (|| -> Result<()> {
                        let reloaded = core::Group::load(&st.provider, gid)?;
                        st.group_mut(gid)?.mls = reloaded;
                        st.load_epoch_keys(gid)?;
                        Ok(())
                    })(),
                );
                return Err(err);
            }
        };
        if scrubbed {
            st.scrub = true;
        }

        let current = st.group(gid)?.mls.epoch();
        // Destructive cleanup deferred until AFTER savepoint release: drop remaining unopened rows of evicted epochs
        // (`ep < current - 1`, or all on `gone`).
        let evicted_claims: Vec<_> = st
            .group(gid)?
            .unopened_meta
            .iter()
            .filter(|&(_, &(ep, _, _))| applied.gone || ep < current.saturating_sub(1))
            .map(|(claim, _)| claim.clone())
            .collect();
        for claim in evicted_claims {
            st.drop_unopened(gid, &claim)?;
        }

        let me = st.me().to_vec();
        let g = st.groups.get_mut(gid).unwrap();
        g.evict.on_epoch_applied(ending);
        g.rec.prev_epoch_ended_at = corrected();
        g.known_head_epoch = g.known_head_epoch.max(current);
        let new_carrier = g.mls.carrier().to_owned();
        if new_carrier != prev_carrier {
            g.rec.retired_carriers.retain(|u| u != &new_carrier);
            if !g.rec.retired_carriers.contains(&prev_carrier) {
                g.rec.retired_carriers.push(prev_carrier);
                if g.rec.retired_carriers.len() > 32 {
                    g.rec.retired_carriers.remove(0);
                }
            }
        }

        let by = Member::from(g.mls.members().iter().find(|m| m.index == applied.by).expect("a committer stays a member"));
        g.note_seen(&me, &by.key.0, now);

        if !applied.added.is_empty() || !applied.removed.is_empty() {
            g.rec.stirred = true;
        }
        if applied.own {
            g.rec.committed = current;
            if applied.updated {
                (g.rec.updated, g.rec.stirred) = (now, false);
            }
        }

        // Durable crash-safe `#17.` admission: ONLY publish SfJoinResponse::Admitted when `applied.own && admission.is_some()`.
        if applied.own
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
            put(&st.provider, &commit_key(gid, ending), &admitted)?;
            st.group_mut(gid)?.rec.commits.push((ending, now));
            st.on_admission_applied(gid, ending, &admitted)?;
        } else {
            let adm_key = admitting_key(gid, ending);
            if st.provider.get(&adm_key)?.is_some() {
                st.drop_admission(&AdmittingKey { gid: gid.to_vec(), epoch: ending })?;
            }
        }

        // Verified `EpochMoved`: persisted & emitted using `ending`'s consensus-bound carrier URL (retained in `g.epochs`).
        if applied.own
            && let Some(head) = ending_head
        {
            st.group_mut(gid)?.rec.pending_epoch_moved = Some((ending, head));
            st.enqueue_pending_epoch_moved(gid)?;
        }

        // Sync active memberships (`applied.memberships`), mark removed members ended, drop their buffered unopened
        // entries, and run deterministic `Lost` detection on `e_evicted = ending.checked_sub(1)`.
        self.sync_memberships_and_evict_lost(st, gid, &applied, ending)?;

        self.deliver_ready(st, gid)?;
        st.scrub = true;

        let core::Applied { added, removed, gone, .. } = applied;
        for member in &removed {
            st.unhear(gid, &member.key)?;
        }
        st.group_mut(gid)?.rec.position = position;
        if gone {
            self.gone(st, gid, Some(by), &[]);
            return Ok(false);
        }

        // Switch to the new epoch's log BEFORE `evict_stale_outbox` so `known_head_epoch(gid)` reflects the applied
        // epoch (`current`) and does not double-count the just-applied entry on the ending log!
        st.next_log(gid, position)?;

        // Fail closed any durable outbox rows whose epoch aged past `PAST_EPOCHS = 1`.
        let _failed_in_step = st.evict_stale_outbox(gid)?;
        st.carrier_out.push(CarrierOp::NotifyOutboxWorkers(gid.to_vec()));

        let group = Bytes(gid.to_vec());
        for member in &added {
            st.events.push(Event::Joined { group: group.clone(), member: Member::from(member), by: by.clone() });
        }
        for member in &removed {
            st.events.push(Event::Left { group: group.clone(), member: Member::from(member), by: by.clone() });
        }
        if !removed.is_empty() || carrier_changed {
            for (child, other) in &st.groups {
                if other.mls.settings().subgroup.as_ref().is_some_and(|s| s.parent.0 == gid) {
                    self.work.send(Work::Duties(child.clone())).ok();
                }
            }
        }
        Ok(true)
    }

    /// Synchronizes `g.rec.authors` with `applied.memberships`, marks removed memberships ended, and when
    /// `e_evicted = ending.checked_sub(1)` exists (and `!applied.gone`), runs safe deterministic `Lost` detection:
    /// - NEVER mutates target authors from third-party `dep`s.
    /// - Marks prefix `<= base_seq(e')` ONLY when `prior_epoch(e') <= e_evicted`.
    /// - Finalizes an unexact joiner floor ONLY when `e_evicted >= prior_epoch`.
    /// - Sweeps `(base_seq(ep) + 1 ..= max_opened_in(ep)) \ (held ∪ lost)` (catching already-`given_up` holes too!)
    ///   for all `ep <= e_evicted` before pruning `epoch_bases`/`epoch_opened`/`epoch_skipped` (never for `author.ended`).
    /// - Releases dependent `Record`s whose `dep.epoch <= e_evicted` without mutating target authors.
    fn sync_memberships_and_evict_lost(
        &self,
        st: &mut State,
        gid: &[u8],
        applied: &core::Applied,
        ending: u64,
    ) -> Result<()> {
        let now = st.tick();
        let me = st.me().to_vec();
        let active_memberships = &applied.memberships;

        let ended_claims: Vec<(Bytes, u64, u64)> = {
            let g = st.group_mut(gid)?;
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
                author.ended_epoch = Some(ending);
            }
            g.rec.leaves.retain(|(key, joined, _, _)| {
                active_memberships.iter().any(|m| m.key == *key && m.joined == *joined)
            });
            g.unopened_meta
                .keys()
                .filter(|(k, j, _)| g.author(&k.0, *j).is_none_or(|a| a.ended))
                .cloned()
                .collect()
        };
        for claim in ended_claims {
            st.drop_unopened(gid, &claim)?;
        }

        if applied.gone {
            return Ok(());
        }

        // Guard against underflow on `0 -> 1`: only `ending >= 1` actually evicts `e_evicted = ending - 1`.
        let Some(e_evicted) = ending.checked_sub(1) else {
            return Ok(());
        };

        let mut evicted_lost: Vec<Seqs> = Vec::new();
        {
            let g = st.group_mut(gid)?;
            let own = g.rec.since;
            g.rec.evicted_epoch = Some(g.rec.evicted_epoch.map_or(e_evicted, |prev| prev.max(e_evicted)));

            for author in &mut g.rec.authors {
                // Never emit `Lost` for ended memberships; still prune their stale epoch maps.
                if author.ended {
                    author.epoch_bases.retain(|&ep, _| ep > e_evicted);
                    author.epoch_opened.retain(|&ep, _| ep > e_evicted);
                    author.epoch_skipped.retain(|&ep, _| ep > e_evicted);
                    continue;
                }

                let mut newly_lost = Ranges::default();

                // 1. Intra-epoch sweep for all `ep <= e_evicted` before pruning `epoch_bases[ep]`:
                //    catches BOTH un-seen holes AND already-`given_up` holes because we subtract ONLY `held ∪ lost`!
                for (&ep, &(base_seq, _)) in author.epoch_bases.iter().filter(|&(&ep, _)| ep <= e_evicted) {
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

                // 2. Cross-epoch prefix loss from any `e' > e_evicted` whose `prior_epoch <= e_evicted`:
                //    never touches retained `e_evicted + 1`!
                let later_anchors: Vec<(u64, u64)> = author
                    .epoch_bases
                    .iter()
                    .filter(|&(&e_prime, &(_, prior_ep))| e_prime > e_evicted && prior_ep <= e_evicted)
                    .map(|(_, &(base_seq, prior_ep))| (base_seq, prior_ep))
                    .collect();
                for (base_seq, prior_ep) in later_anchors {
                    if !author.baseline_exact {
                        // Finalize unexact joiner floor ONLY now that all epochs `<= prior_ep` are evicted!
                        // When `prior_ep >= own` and `base_seq >= 1`, `base_seq` itself is provably from `prior_ep >= own`,
                        // while `1..=base_seq - 1` may have been pre-join.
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

                // 3. Prune evicted epoch maps.
                author.epoch_bases.retain(|&ep, _| ep > e_evicted);
                author.epoch_opened.retain(|&ep, _| ep > e_evicted);
                author.epoch_skipped.retain(|&ep, _| ep > e_evicted);

                if !newly_lost.is_empty() {
                    author.lost = author.lost.union(&newly_lost);
                    if let Some(s) = author.seqs(&newly_lost) {
                        evicted_lost.push(s);
                    }
                }
            }

            // Coalesce newly lost seqs into `g.rec.lost` for `Control::Lost` broadcast.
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
        }

        if !evicted_lost.is_empty() {
            // Compact `Ranges` in `LostOf.seqs` (never `.iter().collect()`, O(1) anti-OOM!).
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

        // 4. Release any pending dependent `Record` whose `dep.epoch <= e_evicted` WITHOUT mutating target author's
        //    `lost` or `known`.
        let undelivered: Vec<(Bytes, u64, u64)> = {
            let g = st.group(gid)?;
            let mut list = Vec::new();
            for author in &g.rec.authors {
                for seq in author.held.difference(&author.delivered).iter() {
                    list.push((author.key.clone(), author.joined, seq));
                }
            }
            list
        };
        for (key, joined, seq) in undelivered {
            if let Some(mut rec) = st.record_at(gid, &key.0, joined, seq)?
                && !rec.released
                && st.group(gid)?.deps(&rec.header).any(|dep| dep.epoch <= e_evicted)
            {
                rec.released = true;
                st.store(gid, &rec)?;
            }
        }

        Ok(())
    }
}
