//! Reading a group's logs of commits strictly in order, each epoch's from the commit that moved the group to it.
//! Before applying a commit that deletes prior-epoch keys, `cleared()` runs a strictly non-blocking async `EvictPull`
//! (with bounded offline wait: `<= 30 s` on carrier change or self-removal, `<= 60 s` otherwise; `0 ms` skip if the
//! ending epoch is `> 8 d` old). Applying a commit moves cuts, derives and persists new-epoch carrier keys while
//! evicting and zeroizing `e - 1`, publishes `EpochMoved` and `SfJoinResponse::Admitted` ONLY when `applied.own`, and
//! suppresses background watch/reseal/summary/duties while `!st.at_head(gid)`.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result};
use lmk_core::group::{self as core, Verdict};
use lmk_proto::Bytes;
use lmk_proto::clock::corrected;
use lmk_proto::peer::{Admitted, Seqs};
use lmk_proto::ranges::Ranges;
use lmk_proto::sf::SF_TTL_SECS;

use crate::admission::{AdmittingKey, admitting_key};
use crate::carrier::peer::ensure_epoch_keys_in;
use crate::carrier::{CarrierOp, EvictTarget};
use crate::held::Author;
use crate::{Event, Inner, Lost, LostOf, Member, State, Work, put, reload_or_abort, resolve_savepoint};

/// Extra margin beyond the dropbox's 7-day TTL before skipping `EvictPull` on stale offline runs (8 days total).
const EVICT_TTL_SKIP_MS: u64 = (SF_TTL_SECS + 86_400) * 1000;
/// Bounded offline wait when a commit mutates `Settings.carrier` or removes this session (`30 s`).
pub(crate) const EVICT_WAIT_FAST_MS: u64 = 30_000;
/// Bounded offline wait on normal commits (`60 s`).
pub(crate) const EVICT_WAIT_NORMAL_MS: u64 = 60_000;

/// Per-epoch outcome from one async `EvictPull` sweep.
pub(crate) struct EvictOutcome {
    pub(crate) epoch: u64,
    pub(crate) ok_urls: Vec<String>,
    pub(crate) all_non_open_ok: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ArmOutcome {
    TimedOut,
    Emit,
    AlreadyInFlight,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum EvictGate {
    #[default]
    Idle,
    Waiting {
        since: u64,
        limit: u64,
        in_flight: Option<u64>,
    },
}

/// Group-scoped `EvictPull` state machine: tracks whether commit application is waiting on an async dropbox drain,
/// which epochs/URLs have already drained, and the shared offline catch-up wait bound.
#[derive(Default)]
pub(crate) struct Evict {
    gate: EvictGate,
    /// Shared offline wait start across a multi-epoch catch-up pass when all target carriers are already `Open`.
    /// Deliberately kept outside [`EvictGate`] so it spans commits and is NOT cleared on `apply`.
    catchup_since: Option<u64>,
    /// Epochs whose dropbox has already been drained by `EvictPull` across all non-Open URLs.
    drained: HashSet<u64>,
    /// Per-epoch carrier URLs already drained by `EvictPull` (skipped on retry of remaining failed URLs).
    drained_urls: HashMap<u64, HashSet<String>>,
}

impl Evict {
    pub(crate) fn is_waiting(&self) -> bool {
        matches!(self.gate, EvictGate::Waiting { .. })
    }

    pub(crate) fn clear_gate(&mut self) {
        self.gate = EvictGate::Idle;
    }

    pub(crate) fn clear_catchup(&mut self) {
        self.catchup_since = None;
    }

    pub(crate) fn is_drained(&self, epoch: u64) -> bool {
        self.drained.contains(&epoch)
    }

    pub(crate) fn remaining_urls(&self, epoch: u64, all_urls: &[String]) -> Vec<String> {
        let pulled = self.drained_urls.get(&epoch);
        all_urls
            .iter()
            .filter(|u| !pulled.is_some_and(|set| set.contains(u.as_str())))
            .cloned()
            .collect()
    }

    /// Arms or refreshes the `EvictPull` wait gate for `position`. Preserves any existing wait `since` timestamp on
    /// re-entry while updating `limit` to the active commit's bound.
    pub(crate) fn arm(&mut self, now: u64, limit: u64, position: u64, all_targets_open: bool) -> ArmOutcome {
        let (since, prev_in_flight) = match self.gate {
            EvictGate::Idle => (now, None),
            EvictGate::Waiting { since, in_flight, .. } => (since, in_flight),
        };
        let catchup_since = *self.catchup_since.get_or_insert(now);
        let waited = if all_targets_open {
            now.saturating_sub(catchup_since)
        } else {
            now.saturating_sub(since)
        };
        if waited >= limit {
            self.gate = EvictGate::Idle;
            return ArmOutcome::TimedOut;
        }
        if prev_in_flight == Some(position) {
            self.gate = EvictGate::Waiting { since, limit, in_flight: prev_in_flight };
            ArmOutcome::AlreadyInFlight
        } else {
            self.gate = EvictGate::Waiting { since, limit, in_flight: Some(position) };
            ArmOutcome::Emit
        }
    }

    /// Clears `in_flight` if it matches `position`, leaving the gate waiting for retry or completion.
    pub(crate) fn pull_done(&mut self, position: u64) {
        if let EvictGate::Waiting { in_flight, .. } = &mut self.gate
            && *in_flight == Some(position)
        {
            *in_flight = None;
        }
    }

    /// Merges per-epoch URL outcomes from a completed `EvictPull` (even if the gate position has moved) and clears
    /// `catchup_since` if any server responded successfully. Returns `true` iff at least one epoch became drained.
    pub(crate) fn merge_outcomes(&mut self, outcomes: Vec<EvictOutcome>, any_server_ok: bool) -> bool {
        if any_server_ok {
            self.catchup_since = None;
        }
        let mut any_epoch_drained = false;
        for outcome in outcomes {
            let set = self.drained_urls.entry(outcome.epoch).or_default();
            let had_some = !set.is_empty();
            let any_new = !outcome.ok_urls.is_empty();
            set.extend(outcome.ok_urls);
            if outcome.all_non_open_ok && (any_new || had_some) {
                self.drained.insert(outcome.epoch);
                any_epoch_drained = true;
            }
        }
        any_epoch_drained
    }

    /// Resets the per-commit gate and retires drained history strictly older than `ending`.
    /// Deliberately preserves `catchup_since` across commits (F36).
    pub(crate) fn on_epoch_applied(&mut self, ending: u64) {
        self.gate = EvictGate::Idle;
        self.drained.retain(|&ep| ep >= ending);
        self.drained_urls.retain(|&ep, _| ep >= ending);
    }

    pub(crate) fn deadline(&self) -> Option<u64> {
        match self.gate {
            EvictGate::Waiting { since, limit, .. } if limit > 0 => Some(since.saturating_add(limit)),
            _ => None,
        }
    }

    pub(crate) fn timed_out(&self, now_ms: u64) -> bool {
        match self.gate {
            EvictGate::Waiting { since, limit, .. } if limit > 0 => now_ms.saturating_sub(since) >= limit,
            _ => false,
        }
    }

    pub(crate) fn next_wakeup(&self, now_ms: u64) -> Option<u64> {
        if !self.is_waiting() {
            return None;
        }
        let poll_tick = now_ms + 1_000;
        Some(self.deadline().map_or(poll_tick, |d| d.min(poll_tick)))
    }

    #[cfg(test)]
    pub(crate) fn mark_drained(&mut self, epoch: u64) {
        self.drained.insert(epoch);
    }

    #[cfg(test)]
    pub(crate) fn drained_urls_for(&self, epoch: u64) -> Option<&HashSet<String>> {
        self.drained_urls.get(&epoch)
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
                    && g.active_healthy_servers > 0
                {
                    g.evict.clear_catchup();
                }
                if did_advance && st.group(gid)?.mls.active() {
                    st.reseal_tip(gid)?;
                    let epoch = st.group(gid)?.mls.epoch();
                    let (stale_fifo, delayed_stale) = self.carrier.take_stale_held_seq(gid, epoch);
                    let stale_unreceipted = match delayed_stale {
                        Some(min_seq) => st.min_unreceipted_stale_seq_from(gid, min_seq, epoch)?,
                        None => None,
                    };
                    let trigger_seq = match (stale_fifo, stale_unreceipted) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (a, b) => a.or(b),
                    };
                    if let Some(stale_seq) = trigger_seq {
                        let now_ms = st.tick();
                        st.start_refresh_rotation_from(gid, now_ms, Some(stale_seq))?;
                    }
                    st.enqueue_own_intro(gid)?;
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
            Verdict::Commit { removes, carrier_changed } => {
                return self.apply(st, gid, position, entry, removes, carrier_changed);
            }
        }
        st.group_mut(gid)?.rec.position = position;
        Ok(true)
    }

    /// Strictly non-blocking `EvictPull` gate inside a synchronous `Step`.
    ///
    /// - Skips immediately (`Ok(true)`) if `e == 0 && !removes`, or `prev_epoch_ended_at` is `> 8 d` old, or
    ///   `evict_pulled` already covers all target epochs (`{e-1}` normal; `{e-1, e}` on `removes`).
    /// - Enforces bounded offline wait (`<= 30 s` on `carrier_changed || removes`; `<= 60 s` otherwise) so failover
    ///   commits and security removals never deadlock.
    /// - Otherwise emits `CarrierOp::EvictPull` (using each target epoch's snapshotted `carrier_urls`) and returns
    ///   `Ok(false)` without blocking `MutexGuard<State>`.
    pub(crate) fn cleared(
        &self,
        st: &mut State,
        gid: &[u8],
        position: u64,
        removes: bool,
        carrier_changed: bool,
    ) -> Result<bool> {
        let now = st.tick();
        let epoch = st.group(gid)?.mls.epoch();
        if epoch == 0 && !removes {
            st.group_mut(gid)?.evict.clear_gate();
            return Ok(true);
        }
        let prior = epoch.saturating_sub(1);
        // Open any already-buffered unopened ciphertexts within window before checking lacking/evict status.
        self.open_all(st, gid, prior, false)?;
        self.deliver_ready(st, gid)?;

        let g = st.group(gid)?;
        let candidate_epochs: Vec<u64> = if removes {
            if epoch == 0 { vec![0] } else { vec![epoch - 1, epoch] }
        } else {
            vec![epoch - 1]
        };

        let stale_prior = g.rec.prev_epoch_ended_at > 0
            && corrected().saturating_sub(g.rec.prev_epoch_ended_at) > EVICT_TTL_SKIP_MS;

        let mut targets = Vec::new();
        for ep in candidate_epochs {
            if ep < epoch && stale_prior {
                continue;
            }
            if g.evict.is_drained(ep) {
                continue;
            }
            if let Some(ec) = g.epochs.get(&ep)
                && !ec.carrier_urls.is_empty()
            {
                let remaining_urls = g.evict.remaining_urls(ep, &ec.carrier_urls);
                if remaining_urls.is_empty() {
                    continue;
                }
                targets.push(EvictTarget {
                    epoch: ep,
                    tag: ec.keys.tag,
                    outer_aead_key: ec.keys.outer_aead_key,
                    carrier_urls: remaining_urls,
                });
            }
        }

        if targets.is_empty() {
            st.group_mut(gid)?.evict.clear_gate();
            return Ok(true);
        }

        let limit = if carrier_changed || removes {
            EVICT_WAIT_FAST_MS
        } else {
            EVICT_WAIT_NORMAL_MS
        };
        let all_targets_open = targets
            .iter()
            .all(|t| t.carrier_urls.iter().all(|u| self.carrier.is_open(u)));
        let g = st.group_mut(gid)?;
        match g.evict.arm(now, limit, position, all_targets_open) {
            ArmOutcome::TimedOut => {
                tracing::debug!(
                    "EvictPull wait bound ({limit} ms) elapsed at position {position} (carrier_changed={carrier_changed}, removes={removes}, all_open={all_targets_open}); proceeding"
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
            ArmOutcome::AlreadyInFlight => Ok(false),
        }
    }

    /// Applies the commit at `position`, unless it waits on async `EvictPull`; false if it waits or removed this session.
    fn apply(
        &self,
        st: &mut State,
        gid: &[u8],
        position: u64,
        entry: &[u8],
        removes: bool,
        carrier_changed: bool,
    ) -> Result<bool> {
        if !self.cleared(st, gid, position, removes, carrier_changed)? {
            return Ok(false);
        }
        let now = st.tick();
        let ending = st.group(gid)?.mls.epoch();
        let ending_log_id = st.group(gid)?.rec.log.0.clone();
        let ending_head = st.logs.get(&ending_log_id).and_then(|l| l.head.clone());

        // Non-destructive pre-savepoint pass: open any in-window unopened items and deliver ready messages,
        // and snapshot `lacking` / `Event::Lost` WITHOUT mutating `g.rec` or `st.events` or dropping rows yet.
        self.open_all(st, gid, ending.saturating_sub(1), false)?;
        if removes {
            self.open_all(st, gid, ending, false)?;
        }
        self.deliver_ready(st, gid)?;
        st.save(gid)?;
        let lacking = st.group(gid)?.lacking();
        let lost_event = (!lacking.is_empty()).then(|| {
            let messages: Vec<LostOf> = lacking
                .iter()
                .map(|lost| LostOf {
                    from: st.member_by_key(gid, &lost.key.0),
                    joined: lost.joined,
                    seqs: lost.seqs.iter().collect(),
                    ids: Vec::new(),
                })
                .collect();
            let member = st.member_by_key(gid, st.me());
            Event::Lost(Lost { group: Bytes(gid.to_vec()), member, messages })
        });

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
                ensure_epoch_keys_in(&st.provider, &mut st.groups, &st.dir_carriers, gid)?.1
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
        // Destructive cleanup deferred until AFTER savepoint release: drop out-of-window unopened rows of evicted
        // epochs (`sealed < current - 1`, or all on `gone`) and apply deferred `lose()` mutations.
        let evicted_claims: Vec<_> = st
            .group(gid)?
            .unopened_meta
            .iter()
            .filter(|&(_, &(sealed, _))| applied.gone || sealed < current.saturating_sub(1))
            .map(|(claim, _)| claim.clone())
            .collect();
        for claim in evicted_claims {
            st.drop_unopened(gid, &claim)?;
        }
        if !lacking.is_empty() {
            let g = st.group_mut(gid)?;
            for Seqs { key, joined, seqs } in &lacking {
                let author = g.author_mut(&key.0, *joined).context("an author")?;
                author.lost = author.lost.union(seqs);
            }
            // Rule 3: lose() NEVER sets g.summary_dirty.
            g.rec.lost.extend(lacking);
            if let Some(ev) = lost_event {
                st.events.push(ev);
            }
        }

        let me = st.me().to_vec();
        let g = st.groups.get_mut(gid).unwrap();
        // Rule 3: apply() NEVER sets g.summary_dirty.
        g.evict.on_epoch_applied(ending);
        g.rec.prev_epoch_ended_at = corrected();
        g.sync_epoch_budgets(&me);
        g.tip_dirty = true;
        if g.refresh_active && g.refresh_next_at.is_none() {
            g.refresh_next_at = Some(now);
        }

        let by = Member::from(g.mls.members().iter().find(|m| m.index == applied.by).expect("a committer stays a member"));
        st.group_mut(gid)?.note_seen(&me, &by.key.0, now);

        let g = st.group_mut(gid)?;
        if !applied.added.is_empty() || !applied.removed.is_empty() {
            g.rec.stirred = true;
        }
        if applied.own {
            g.rec.committed = current;
            if applied.updated {
                (g.rec.updated, g.rec.stirred) = (now, false);
            }
        }

        // Durable crash-safe `#16.` admission: ONLY publish SfJoinResponse::Admitted when `applied.own && admission.is_some()`.
        // Whenever `!applied.own` (lost race) or no admission, delete any orphaned `node/admitting/<gid>/<ending_be>`.
        if applied.own
            && let Some(core::Admission { welcome, cut, sig }) = applied.admission.take()
        {
            let admitted = Admitted { commit: Bytes(inner), welcome: Bytes(welcome), cut, sig: Bytes(sig) };
            put(&st.provider, &commit_key(gid, ending), &admitted)?;
            st.group_mut(gid)?.rec.commits.push((ending, now));
            st.on_admission_applied(gid, ending, &admitted)?;
        } else {
            let adm_key = admitting_key(gid, ending);
            if st.provider.get(&adm_key)?.is_some() {
                st.drop_admission(&AdmittingKey { gid: gid.to_vec(), epoch: ending })?;
            }
        }

        // Verified `EpochMoved`: persisted & emitted using `ending`'s snapshotted carrier_urls (retained in `g.epochs`).
        if applied.own
            && let Some(head) = ending_head
        {
            st.group_mut(gid)?.rec.pending_epoch_moved = Some((ending, head));
            st.enqueue_pending_epoch_moved(gid)?;
        }

        self.cuts(st, gid, &applied, ending)?;
        self.deliver_ready(st, gid)?;
        if applied.own {
            st.present(gid)?;
        }
        st.scrub = true;

        let core::Applied { added, removed, gone, .. } = applied;
        for member in &removed {
            st.unhear(gid, &member.key)?;
        }
        st.group_mut(gid)?.rec.position = position;
        if gone {
            self.gone(st, gid, Some(by));
            return Ok(false);
        }

        st.next_log(gid, position)?;

        let group = Bytes(gid.to_vec());
        for member in &added {
            st.events.push(Event::Joined { group: group.clone(), member: Member::from(member), by: by.clone() });
        }
        for member in &removed {
            st.events.push(Event::Left { group: group.clone(), member: Member::from(member), by: by.clone() });
        }
        if !removed.is_empty() {
            for (child, other) in &st.groups {
                if other.mls.settings().subgroup.as_ref().is_some_and(|s| s.parent.0 == gid) {
                    self.work.send(Work::Duties(child.clone())).ok();
                }
            }
        }
        Ok(true)
    }

    /// Moves the memberships as an applied commit says: each cut, what it kept above this session's baselines to hold
    /// before the next commit, the kept sealings frozen, the memberships that ended and began.
    fn cuts(&self, st: &mut State, gid: &[u8], applied: &core::Applied, ending: u64) -> Result<()> {
        let now = st.tick();
        let me = st.me().to_vec();
        let g = st.group_mut(gid)?;
        let own = g.mls.joined(&me).or_else(|| applied.cut.iter().find(|r| r.key.0 == me).map(|r| r.joined));
        let mut keep = Vec::new();
        let mut kept_own = Ranges::default();
        for r in &applied.cut {
            if g.author(&r.key.0, r.joined).is_none() {
                g.rec.authors.push(Author::new(r.key.clone(), r.joined, 0));
            }
            if own.is_some_and(|own| r.epoch < own) {
                g.before(&r.key.0, r.joined, r.seq);
            }
            let author = g.author_mut(&r.key.0, r.joined).unwrap();
            let kept = Ranges::range(author.cut.max(author.baseline) + 1, r.seq);
            if r.key.0 == me && Some(r.joined) == own {
                kept_own = kept.clone();
            }
            (author.cut, author.known) = (r.seq, author.known.max(r.seq));
            for (seq, sealed) in author.sealed.range(..=r.seq) {
                if *sealed != ending {
                    author.servable.remove(*seq);
                }
            }
            author.sealed.retain(|seq, _| *seq > r.seq);
            keep.extend(author.seqs(&kept));
        }
        g.rec.keep = keep;
        let state = g.mls.cut().to_vec();
        for r in &state {
            if g.author(&r.key.0, r.joined).is_none() {
                g.rec.authors.push(Author::new(r.key.clone(), r.joined, 0));
            }
        }
        let mut dropped = Vec::new();
        for author in g.rec.authors.iter_mut().filter(|a| !a.ended && !state.iter().any(|r| r.key == a.key && r.joined == a.joined)) {
            (author.ended, author.ended_at) = (true, now);
            let past = author.held.difference(&author.delivered).difference(&Ranges::range(1, author.cut));
            for seq in past.iter() {
                dropped.push((author.key.clone(), author.joined, seq));
            }
            author.held = author.held.difference(&past);
            author.servable = author.servable.difference(&past);
            author.sealed.clear();
        }
        g.rec.leaves.retain(|(key, joined, _, _)| state.iter().any(|r| r.key == *key && r.joined == *joined));
        for (key, joined, seq) in dropped {
            if let Some(record) = st.record_at(gid, &key.0, joined, seq)? {
                st.unstore(gid, &record)?;
            }
        }
        if let Some(joined) = own {
            for seq in kept_own.iter() {
                if let Some(mut record) = st.record_at(gid, &me, joined, seq)? {
                    record.plaintext = None;
                    st.store(gid, &record)?;
                }
            }
        }
        Ok(())
    }
}
