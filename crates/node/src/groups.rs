//! Changing a group: commits built on its current epoch with consensus-bound single carrier URL and per-removed-member
//! `final_seqs`, retried until one wins (`commit`), and leaving the group behind with an atomic SQLite prefix scrub.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail, ensure};
use lmk_core::group::{Change, Group};
use lmk_core::provider::SqliteProvider;
use lmk_membership::{Expired, Refused};
use lmk_proto::Bytes;
use lmk_proto::directory::{self, Directory};
use lmk_proto::group::{Carrier, Control, Service, Settings};

use crate::admission::admitting_prefix;
use crate::carrier::{
    CarrierOp, cursor_prefix, epoch_prefix, invite_sk_prefix, notify_key, notify_msg_key,
    outbox_meta_prefix, outbox_wire_prefix, quota_prefix, send_failed_prefix,
};
use crate::held::unopened_prefix;
use crate::logs::Log;
use crate::sending::{
    PersistedNotification, alloc_notify_id_in, send_terminal_in, transfer_to_terminal_outbox_in,
};
use crate::{G, Inner, Leave, Member, SendError, State, Work, rec_key, reload_or_abort, resolve_savepoint};

const COMMIT_TRIES: u32 = 5;

/// Safety margin applied to `retired_carriers` timestamps when evaluating a sibling `< FRESH` disk cache
/// entry (`dc.from_cache == true`), guarding against 1-second filesystem mtime granularity and inter-process
/// clock jitter so a cache written before `A -> B` was applied can never revert `B -> A`.
const FRESH_CACHE_RETIRED_MARGIN_MS: u64 = 10_000;

/// Wraps an MLS `Group::commit()` validation rejection so callers (e.g. `admission.rs`) can distinguish definitive
/// MLS commit validation failures from transient network / membership-service errors.
#[derive(Debug)]
pub(crate) struct CommitRejected(pub(crate) anyhow::Error);

impl std::fmt::Display for CommitRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#}", self.0)
    }
}

impl std::error::Error for CommitRejected {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref())
    }
}

impl State {
    /// Returns the parent group iff it is active locally and verified at its current log head.
    pub(crate) fn parent_ready(&self, parent_gid: &[u8]) -> Option<&G> {
        self.groups
            .get(parent_gid)
            .filter(|p| p.mls.active() && p.initial_head_checked && p.at_log_head)
            .filter(|p| {
                self.at_head(parent_gid)
                    && !self.logs.get(&p.rec.log.0).is_some_and(|l| l.behind_seen())
            })
    }

    /// Desired consensus-bound single carrier URL for automatic adoption commits on `gid`:
    /// - Non-admins never move the carrier (returns `g.mls.carrier()`).
    /// - Subgroup: requires active parent at head with initial head verified (prevents lagging-parent reversion).
    /// - `Carrier::Mailbox { url }`: `url`.
    /// - `Carrier::Directory`: requires a `dir_carriers[domain]` entry freshly verified in this process after
    ///   `g.rec.prev_epoch_ended_at` and not in `g.rec.retired_carriers` (prevents stale-cache flapping).
    pub(crate) fn desired_carrier_for_adoption(&self, gid: &[u8]) -> Result<String> {
        let g = self.group(gid)?;
        if !g.mls.admin(self.me()) {
            return Ok(g.mls.carrier().to_owned());
        }
        let settings = g.mls.settings();
        if let Some(sub) = &settings.subgroup {
            return Ok(self
                .parent_ready(&sub.parent.0)
                .map(|p| p.mls.carrier().to_owned())
                .unwrap_or_else(|| g.mls.carrier().to_owned()));
        }
        match &settings.carrier {
            Some(Carrier::Mailbox { url, .. }) => Ok(url.clone()),
            Some(Carrier::Directory) => {
                if let Service::Serve { domain, key, .. } = &settings.membership
                    && let Ok(key_arr) = <[u8; 32]>::try_from(key.0.as_slice())
                    && let Some(dc) = self.dir_carriers.get(&(domain.clone(), key_arr))
                    && dc.verified_in_process
                    && dc.verified_at > g.rec.prev_epoch_ended_at
                    && {
                        let margin = if dc.from_cache { FRESH_CACHE_RETIRED_MARGIN_MS } else { 0 };
                        g.rec
                            .retired_carriers
                            .get(&dc.url)
                            .is_none_or(|&retired_at| dc.verified_at > retired_at.saturating_add(margin))
                    }
                {
                    return Ok(dc.url.clone());
                }
                Ok(g.mls.carrier().to_owned())
            }
            _ => Ok(g.mls.carrier().to_owned()),
        }
    }

    /// Resolves `Change.carrier` for a commit on `gid`, accounting for an optional `Settings` change.
    /// Non-admins always retain `g.mls.carrier()` (`rules()` forbids non-admin carrier moves).
    /// Carrier-neutral `Settings` edits (`next.carrier == g.mls.settings().carrier`) always retain `g.mls.carrier()`
    /// rather than consulting `dir_carriers` (Astra M3).
    pub(crate) fn commit_carrier(&self, gid: &[u8], next_settings: Option<&Settings>) -> Result<String> {
        let g = self.group(gid)?;
        if !g.mls.admin(self.me()) {
            return Ok(g.mls.carrier().to_owned());
        }
        let Some(next) = next_settings else {
            return self.desired_carrier_for_adoption(gid);
        };
        if next.subgroup.is_some() {
            return self.desired_carrier_for_adoption(gid);
        }
        if next.carrier == g.mls.settings().carrier {
            return Ok(g.mls.carrier().to_owned());
        }
        match &next.carrier {
            Some(Carrier::Mailbox { url, .. }) => Ok(url.clone()),
            Some(Carrier::Directory) => {
                let Service::Serve { domain, key, .. } = &next.membership else {
                    bail!("unsupported membership service authority");
                };
                let key_arr = <[u8; 32]>::try_from(key.0.as_slice()).ok();
                if let Some(key_arr) = key_arr
                    && let Some(dc) = self.dir_carriers.get(&(domain.clone(), key_arr))
                {
                    Ok(dc.url.clone())
                } else if matches!(g.mls.settings().carrier, Some(Carrier::Directory)) {
                    Ok(g.mls.carrier().to_owned())
                } else if domain == lmk_proto::links::DOMAIN {
                    Ok(Directory::builtin().carrier(domain))
                } else {
                    Ok(directory::carrier_url(domain))
                }
            }
            Some(Carrier::Newer(_)) => bail!("unsupported carrier kind"),
            None => bail!("a top-level group must set a carrier"),
        }
    }

    /// Computes sorted, unique `(key, final_seq)` bounds for every leaf index in `removing` when this session is an
    /// admin (`0` fallback if no message has been seen). Returns empty for non-admins (`rules()` forbids non-admin
    /// `final_seqs`).
    pub(crate) fn final_seqs_for(&self, gid: &[u8], removing: &[u32]) -> Result<Vec<(Bytes, u64)>> {
        let g = self.group(gid)?;
        if removing.is_empty() || !g.mls.admin(self.me()) {
            return Ok(Vec::new());
        }
        let members = g.mls.members();
        let mut out: Vec<(Bytes, u64)> = Vec::with_capacity(removing.len());
        for &leaf_idx in removing {
            let Some(m) = members.iter().find(|m| m.index == leaf_idx) else { continue };
            let final_seq = match g.left(&m.key) {
                Some((seq, _)) if seq > 0 => seq,
                _ => g.current(&m.key).map_or(0, |a| a.last()),
            };
            out.push((Bytes(m.key.clone()), final_seq));
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out.dedup_by(|a, b| a.0 == b.0);
        Ok(out)
    }
}

impl Inner {
    /// Commits a change built on the group's current epoch, supplying the resolved consensus-bound carrier URL and
    /// `final_seqs`, posts its entry to the epoch's log, and reads the log until it is known whether it won its epoch;
    /// if another commit won, builds it again. Returns the epoch it ended; none once the change has no effect (`None`),
    /// and it commits nothing.
    pub(crate) async fn commit(&self, gid: &[u8], change: impl Fn(&State, &G) -> Result<Option<Change>>) -> Result<Option<u64>> {
        self.commit_with(gid, change, None::<fn(&mut State, u64) -> Result<()>>).await
    }

    /// Like [`Self::commit`], additionally executing an optional pre-`append` hook `on_staged(st, epoch)` inside the
    /// SAME SQLite `Step` transaction that stages `g.mls.commit()` (used to persist `PendingAdmission` atomically
    /// before `append()`).
    pub(crate) async fn commit_with(
        &self,
        gid: &[u8],
        change: impl Fn(&State, &G) -> Result<Option<Change>>,
        on_staged: Option<impl Fn(&mut State, u64) -> Result<()>>,
    ) -> Result<Option<u64>> {
        let lock = self.committing.lock().unwrap().entry(gid.to_vec()).or_default().clone();
        let _committing = lock.lock().await;
        let mut built = None;
        for _ in 0..COMMIT_TRIES {
            self.caught_up(gid).await?;
            let (entry, prior, service, capability, epoch) = {
                let mut st = self.lock();
                let st = &mut *st;
                let g = st.group(gid)?;
                ensure!(!st.log(&g.rec.log.0)?.stale(), Expired(g.rec.log.0.as_slice().try_into()?));
                let (service, capability, epoch) = (g.mls.settings().membership, st.capability(&g.rec.log.0)?, g.mls.epoch());
                match g.mls.posted() {
                    Some(posted) => (posted.to_vec(), true, service, capability, epoch),
                    None => {
                        let Some(mut change) = change(st, g)? else { return Ok(None) };
                        let is_admin = g.mls.admin(st.me());
                        if change.carrier.is_empty() || !is_admin {
                            change.carrier = st.commit_carrier(gid, change.settings.as_ref())?;
                        }
                        if !is_admin {
                            change.final_seqs.clear();
                        } else if change.final_seqs.is_empty() && !change.remove.is_empty() {
                            change.final_seqs = st.final_seqs_for(gid, &change.remove)?;
                        }
                        let prev_carrier = g.mls.carrier().to_owned();
                        let moving_carrier = change.carrier != prev_carrier;
                        let g = st.groups.get_mut(gid).unwrap();
                        let commit = g.mls.commit(&st.provider, &st.session, change).map_err(CommitRejected)?;
                        if moving_carrier {
                            g.last_carrier_proposal_epoch = Some(epoch);
                        }
                        if let Some(hook) = &on_staged
                            && let Err(err) = hook(st, epoch)
                        {
                            // Never leave a staged MLS Add persisted without its pre-append PendingAdmission.
                            let g = st.groups.get_mut(gid).unwrap();
                            let _ = g.mls.cancel(&st.provider);
                            if g.last_carrier_proposal_epoch == Some(epoch) {
                                g.last_carrier_proposal_epoch = None;
                            }
                            return Err(err);
                        }
                        built = Some(commit.entry.clone());
                        (commit.entry, false, service, capability, epoch)
                    }
                }
            };
            match self.clients.client(&service)?.append(&capability, std::slice::from_ref(&entry)).await {
                Ok(_) => {}
                // A refusal that may pass keeps an entry posted before, as an earlier attempt may have landed.
                Err(error) if prior && error.downcast_ref::<Refused>().is_some_and(|refused| refused.0.is_transient()) => return Err(error),
                Err(error) if error.is::<Refused>() => {
                    let mut st = self.lock();
                    let st = &mut *st;
                    let g = st.groups.get_mut(gid).context("left the group")?;
                    g.mls.cancel(&st.provider)?;
                    if g.last_carrier_proposal_epoch == Some(epoch) {
                        g.last_carrier_proposal_epoch = None;
                    }
                    // Retain any pre-append `node/admitting/<gid>/<epoch>` until the epoch advances:
                    // `mls.cancel()` keeps the staged commit in `state.cancelled` (F23), so if an untrusted
                    // membership service appends the refused Add anyway, `reading.rs::apply()` merges it and
                    // `on_admission_applied()` still publishes `SfJoinResponse::Admitted` (otherwise
                    // `reading.rs::apply()` / `duties::expire()` scrubs it once the epoch advances).
                    return Err(error);
                }
                Err(error) => tracing::debug!("appending a commit, which the log may show: {error:#}"),
            }
            self.caught_up(gid).await?;
            // The one commit of this session's that can apply is the one it posted.
            if built.as_ref() == Some(&entry) && self.read_state().group(gid)?.rec.committed == epoch + 1 {
                return Ok(Some(epoch));
            }
        }
        bail!("the group kept changing over {COMMIT_TRIES} tries; try again")
    }

    /// Reads a group's logs from their service, each epoch's it moves to, through the current one's end.
    pub(crate) async fn read_group(&self, gid: &[u8]) -> Result<()> {
        loop {
            let log = self.read_state().group(gid)?.rec.log.0.clone();
            self.read(&log).await?;
            if self.read_state().group(gid)?.rec.log.0 == log {
                return Ok(());
            }
        }
    }

    /// Reads the group's logs, and waits until this session applied them to the head it read.
    pub(crate) async fn caught_up(&self, gid: &[u8]) -> Result<()> {
        self.caught_up_with(gid, false).await
    }

    /// Reads the group's logs and waits until applied; when `verify` is true, stamps the refresh cache on the terminal
    /// read of the current epoch's log.
    pub(crate) async fn caught_up_with(&self, gid: &[u8], verify: bool) -> Result<()> {
        let mut read = Vec::new();
        loop {
            let advanced = self.advanced.notified();
            tokio::pin!(advanced);
            advanced.as_mut().enable();
            let (log, at_head) = {
                let st = self.read_state();
                let g = st.group(gid)?;
                ensure!(g.mls.active(), "this session was removed from the group");
                (g.rec.log.0.clone(), st.at_head(gid))
            };
            if log != read {
                self.read_log(&log, verify).await?;
                read = log;
            } else if at_head {
                return Ok(());
            } else {
                advanced.await;
            }
        }
    }
}

struct ForgetPlan {
    logs: Vec<Vec<u8>>,
    matching_joins: Vec<([u8; 32], Vec<u8>)>,
    remaining_logs: Vec<Bytes>,
    remaining_groups: Vec<Bytes>,
}

fn prepare_forget(st: &State, gid: &[u8]) -> ForgetPlan {
    let logs = st.group_logs(gid);
    let matching_joins = st
        .pending_joins
        .iter()
        .filter(|(_, p)| p.group.as_slice() == gid)
        .map(|(h, p)| (*h, p.key_package.0.clone()))
        .collect();
    let remaining_logs = st
        .logs
        .keys()
        .filter(|id| !logs.contains(id))
        .map(|id| Bytes(id.clone()))
        .collect();
    let remaining_groups = st
        .groups
        .keys()
        .filter(|id| id.as_slice() != gid)
        .map(|id| Bytes(id.clone()))
        .collect();
    ForgetPlan { logs, matching_joins, remaining_logs, remaining_groups }
}

fn forget_db_in(
    provider: &SqliteProvider,
    logs_map: &BTreeMap<Vec<u8>, Log>,
    gid: &[u8],
    mls: &mut Group,
    plan: &ForgetPlan,
) -> Result<()> {
    for log_id in &plan.logs {
        if let Some(log) = logs_map.get(log_id) {
            for position in 1..=log.length() {
                provider.delete(&crate::logs::entry_key(log_id, position))?;
            }
            provider.delete(&crate::logs::log_key(log_id))?;
        }
    }
    crate::put(provider, b"node/logs", &plan.remaining_logs)?;
    // Atomic prefix purge of all message/seq/delivered/commit/outbox/send_failed/carrier/admitting/invite_sk state.
    provider.delete_prefix(&[b"node/message/".as_slice(), gid, b"/"].concat())?;
    provider.delete_prefix(&[b"node/seq/".as_slice(), gid, b"/"].concat())?;
    provider.delete_prefix(&[b"node/delivered/".as_slice(), gid, b"/"].concat())?;
    provider.delete_prefix(&[b"node/commit/".as_slice(), gid, b"/"].concat())?;
    provider.delete_prefix(&outbox_meta_prefix(gid))?;
    provider.delete_prefix(&outbox_wire_prefix(gid))?;
    provider.delete_prefix(&send_failed_prefix(gid))?;
    provider.delete_prefix(&epoch_prefix(gid))?;
    provider.delete_prefix(&cursor_prefix(gid))?;
    provider.delete_prefix(&quota_prefix(gid))?;
    provider.delete_prefix(&unopened_prefix(gid))?;
    provider.delete_prefix(&admitting_prefix(gid))?;
    provider.delete_prefix(&invite_sk_prefix(gid))?;
    for (hash, kp) in &plan.matching_joins {
        lmk_core::group::delete_key_package(provider, kp)?;
        provider.delete(&crate::admission::joining_key(hash))?;
    }
    provider.delete(&rec_key(gid))?;
    mls.delete_stored(provider)?;
    crate::put(provider, b"node/groups", &plan.remaining_groups)?;
    Ok(())
}

/// Streams any unshown incoming non-control payloads for `gid` one message at a time directly into
/// `node/notify_msg/<event_id_be>/<idx_be>` inside an active forget savepoint BEFORE `forget_db_in` deletes
/// `node/message/<gid>/*` and `node/delivered/<gid>/*`, avoiding accumulating a `Vec<Message>` during the SQLite
/// commit (Astra R7 H3 / R8 H4 / R8 M7 / Neon R9 M1 / Astra R10 M1).
fn persist_unshown_final_messages_in(
    provider: &SqliteProvider,
    g: &G,
    gid: &[u8],
    me: &[u8],
    event_id: u64,
) -> Result<Vec<Bytes>> {
    let rec = &g.rec;
    let mut final_reply_to_me = Vec::new();
    let mut msg_idx: u64 = 0;
    for index in rec.first.max(1)..=rec.index {
        let Some(id) = crate::get::<Bytes>(provider, &crate::held::delivered_key(gid, index))? else {
            continue;
        };
        let Some(record) = crate::get::<crate::held::Record>(provider, &crate::held::record_key(gid, &id.0))? else {
            continue;
        };
        let shown = g
            .author(&record.header.author.0, record.header.joined)
            .is_none_or(|a| a.shown.contains(record.header.seq));
        if shown {
            continue;
        }
        let Some(message) = record.message(gid) else {
            continue;
        };
        if !Control::TYPES.contains(&lmk_proto::group::type_of(&message.payload)) && message.sender.key.0 != me {
            if let Some(reply_to) = &message.reply_to
                && crate::get::<crate::held::Record>(provider, &crate::held::record_key(gid, &reply_to.0))?
                    .is_some_and(|target| target.header.author.0 == me)
            {
                final_reply_to_me.push(message.id.clone());
            }
            crate::put(provider, &notify_msg_key(event_id, msg_idx), &message)?;
            msg_idx = msg_idx.saturating_add(1);
        }
    }
    Ok(final_reply_to_me)
}

struct RemovedNotificationData {
    by: Option<Member>,
    not_kept: Vec<Bytes>,
    leave: Option<Leave>,
    parent: Option<Bytes>,
}

fn emit_removed_notification(st: &mut State, gid: &[u8], notification: PersistedNotification) {
    let event_id = notification.event_id();
    match notification.into_event(&st.provider) {
        Ok(ev) => st.events.push(ev),
        Err(err) => {
            st.notifications_replayed = false;
            st.warn(Some(gid), format!("loading final messages for removal event {event_id}: {err:#}"));
        }
    }
}

impl Inner {
    fn finish_forget_mem(&self, st: &mut State, gid: &[u8], plan: ForgetPlan) {
        st.groups.remove(gid);
        for log_id in &plan.logs {
            st.logs.remove(log_id);
        }
        st.invite_sks.retain(|(g, _), _| g != gid);
        st.admitting_retry.retain(|(g, _), _| g != gid);
        st.pre_startup_outbox.retain(|(g, _, _)| g != gid);
        for (hash, _) in &plan.matching_joins {
            st.pending_joins.remove(hash);
            st.pending_welcomes.remove(hash);
            st.joining_retry.remove(hash);
        }
        self.committing.lock().unwrap().remove(gid);
        self.fast_commits.lock().unwrap().remove(gid);
        self.timers.lock().unwrap().remove(gid);
        self.join_req_times.lock().unwrap().retain(|(g, _), _| g != gid);
        self.join_refusal_times.lock().unwrap().retain(|(g, _), _| g != gid);
        st.scrub = true;
        self.advanced.notify_waiters();
    }

    /// Leaves a group behind in ONE atomic SQLite savepoint: all MLS, log, record, outbox, send_failed, carrier,
    /// admitting, invite_sk, and matching joining keys are purged via prefix deletes (while preserving group-independent
    /// `node/notify/*` notifications), `scrub` is set, and `CarrierManager` aborts/zeroizes all non-terminal tasks for
    /// `gid`. On any SQLite error, rolls back the savepoint and preserves in-memory state.
    #[cfg(test)]
    pub(crate) fn forget(&self, st: &mut State, gid: &[u8]) -> Result<()> {
        self.forget_with_removed(st, gid, None).map(drop)
    }

    fn forget_with_removed(
        &self,
        st: &mut State,
        gid: &[u8],
        removed: Option<RemovedNotificationData>,
    ) -> Result<Option<PersistedNotification>> {
        ensure!(st.groups.contains_key(gid), "this session is not in that group");
        let me = st.me().to_vec();
        let plan = prepare_forget(st, gid);
        let mark = st.mark();
        let sp_res = {
            let State { provider, groups, logs, .. } = st;
            let sp = provider.begin_savepoint()?;
            let body_res = (|| -> Result<Option<PersistedNotification>> {
                let pre = if removed.is_some() {
                    let g = groups.get(gid).context("this session is not in that group")?;
                    let event_id = alloc_notify_id_in(provider)?;
                    let final_reply_to_me =
                        persist_unshown_final_messages_in(provider, g, gid, &me, event_id)?;
                    Some((event_id, final_reply_to_me))
                } else {
                    None
                };
                let g = groups.get_mut(gid).context("this session is not in that group")?;
                forget_db_in(provider, logs, gid, &mut g.mls, &plan)?;
                if let (Some((event_id, final_reply_to_me)), Some(rm)) = (pre, removed) {
                    let notification = PersistedNotification::Removed {
                        event_id,
                        group: Bytes(gid.to_vec()),
                        by: rm.by,
                        not_kept: rm.not_kept,
                        leave: rm.leave,
                        parent: rm.parent,
                        final_messages: Vec::new(),
                        final_reply_to_me,
                    };
                    crate::put(provider, &notify_key(event_id), &notification)?;
                    return Ok(Some(notification));
                }
                Ok(None)
            })();
            resolve_savepoint(sp, "forgetting a group", body_res)
        };
        let persisted = match sp_res {
            Ok(p) => p,
            Err(err) => {
                st.rollback_mark(mark);
                reload_or_abort(
                    "reloading group state after forget rollback",
                    (|| -> Result<()> {
                        let reloaded = Group::load(&st.provider, gid)?;
                        st.group_mut(gid)?.mls = reloaded;
                        Ok(())
                    })(),
                );
                return Err(err);
            }
        };
        self.finish_forget_mem(st, gid, plan);
        st.carrier_out.push(CarrierOp::ForgetGroup(gid.to_vec()));
        Ok(persisted)
    }

    /// Forgets a removed group and persists `PersistedNotification::Removed` atomically inside the SAME savepoint so
    /// removal (with `not_kept`, `leave`, and any unshown `final_messages`) survives a crash before session logging
    /// (Astra H10 / R7 H3).
    pub(crate) fn gone_checked(&self, st: &mut State, gid: &[u8], by: Option<Member>) -> Result<()> {
        let inactive = match st.groups.get(gid) {
            Some(g) => !g.mls.active(),
            None => return Ok(()),
        };
        if inactive {
            // Retry final delivery for a self-removed group before forgetting its held records (Astra R5 Med #7).
            self.deliver_ready_unconditional(st, gid)?;
        }
        let Some(g) = st.groups.get(gid) else { return Ok(()) };
        let parent = g.mls.settings().subgroup.map(|s| s.parent);
        let leave = match g.mls.joined(st.me()) {
            Some(joined) if by.is_none() && st.logs[&g.rec.log.0].lapsed.is_some() => {
                let sig = g.mls.leave(&st.session).expect("a member signs its leave");
                Some(Leave { group: Bytes(gid.to_vec()), key: Bytes(st.me().to_vec()), joined, sig })
            }
            _ => None,
        };
        let not_kept = st.not_kept(gid)?;
        let children: Vec<Vec<u8>> = st
            .groups
            .iter()
            .filter(|(_, other)| other.mls.settings().subgroup.as_ref().is_some_and(|s| s.parent.0 == gid))
            .map(|(child, _)| child.clone())
            .collect();
        let rm = RemovedNotificationData { by, not_kept, leave, parent };
        let notification = self
            .forget_with_removed(st, gid, Some(rm))?
            .expect("Removed notification builds PersistedNotification");
        emit_removed_notification(st, gid, notification);
        for child in children {
            self.work.send(Work::Duties(child)).ok();
        }
        Ok(())
    }

    pub(crate) fn gone(&self, st: &mut State, gid: &[u8], by: Option<Member>) {
        if let Err(error) = self.gone_checked(st, gid, by) {
            st.warn(Some(gid), format!("{error:#}"));
        }
    }

    /// Atomically executes subgroup `local_exit` in ONE SQLite savepoint: snapshots `not_kept` BEFORE deleting
    /// `outbox_meta`, seals terminal `Control::Leave` (when `members > 1`), transfers all pending outbox rows + Leave
    /// into durable group-independent `node/terminal_outbox/*`, and runs `forget()` DB deletes. On ANY failure, rolls
    /// back the entire savepoint and restores in-memory state cleanly without dispatching carrier ops or `Event::Removed`.
    pub(crate) fn terminal_exit(&self, st: &mut State, gid: &[u8]) -> Result<()> {
        let now_ms = crate::now();
        let (members_len, parent, leave_artifact, leave_payload) = {
            let g = st.group(gid)?;
            let members_len = g.mls.members().len();
            let parent = g.mls.settings().subgroup.map(|s| s.parent);
            let leave_artifact = match g.mls.joined(st.me()) {
                Some(joined) if st.logs[&g.rec.log.0].lapsed.is_some() => {
                    let sig = g.mls.leave(&st.session).expect("a member signs its leave");
                    Some(Leave { group: Bytes(gid.to_vec()), key: Bytes(st.me().to_vec()), joined, sig })
                }
                _ => None,
            };
            let leave_payload = if members_len > 1 {
                let sig = g.mls.leave(&st.session)?;
                Some(serde_json::to_value(Control::Leave { sig })?)
            } else {
                None
            };
            (members_len, parent, leave_artifact, leave_payload)
        };

        // Snapshot `not_kept` BEFORE `transfer_to_terminal_outbox_in` deletes `outbox_meta`!
        let not_kept = st.not_kept(gid)?;
        let children: Vec<Vec<u8>> = st
            .groups
            .iter()
            .filter(|(_, other)| other.mls.settings().subgroup.as_ref().is_some_and(|s| s.parent.0 == gid))
            .map(|(child, _)| child.clone())
            .collect();
        let plan = prepare_forget(st, gid);
        let saved_rec = st.group(gid)?.rec.clone();
        let saved_sending = st.group(gid)?.sending.clone();
        let mark = st.mark();

        let me = st.me().to_vec();
        let sp_res = {
            let State { provider, session, groups, events, logs, .. } = st;
            let sp = provider.begin_savepoint()?;
            let body_res = (|| -> Result<(bool, PersistedNotification)> {
                let mut wrote_terminal = false;
                if let Some(payload) = &leave_payload {
                    let prepared = match send_terminal_in(provider, session, groups, events, now_ms, gid, payload) {
                        Ok(prepared) => Some(prepared),
                        Err(err) if matches!(err.downcast_ref::<SendError>(), Some(SendError::EpochCap)) => {
                            // Control epoch cap already exhausted: still transfer pending outbox rows and finish
                            // local subgroup exit cleanly instead of wedging `terminal_exit` forever (Astra H12).
                            tracing::warn!(
                                "subgroup terminal_exit skipped Control::Leave due to epoch cap; finishing local exit"
                            );
                            None
                        }
                        Err(err) => return Err(err),
                    };
                    wrote_terminal = transfer_to_terminal_outbox_in(provider, now_ms, gid, prepared)?;
                }
                let event_id = alloc_notify_id_in(provider)?;
                let final_reply_to_me = {
                    let g = groups.get(gid).context("this session is not in that group")?;
                    persist_unshown_final_messages_in(provider, g, gid, &me, event_id)?
                };
                {
                    let g = groups.get_mut(gid).context("this session is not in that group")?;
                    forget_db_in(provider, logs, gid, &mut g.mls, &plan)?;
                }
                let notification = PersistedNotification::Removed {
                    event_id,
                    group: Bytes(gid.to_vec()),
                    by: None,
                    not_kept,
                    leave: leave_artifact,
                    parent,
                    final_messages: Vec::new(),
                    final_reply_to_me,
                };
                crate::put(provider, &notify_key(event_id), &notification)?;
                Ok((wrote_terminal, notification))
            })();
            resolve_savepoint(sp, "terminal subgroup exit", body_res)
        };

        let (wrote_terminal, notification) = match sp_res {
            Ok(out) => out,
            Err(err) => {
                st.rollback_mark(mark);
                reload_or_abort(
                    "reloading group state after terminal_exit rollback",
                    (|| -> Result<()> {
                        let reloaded = Group::load(&st.provider, gid)?;
                        let g = st.group_mut(gid)?;
                        g.mls = reloaded;
                        g.rec = saved_rec;
                        g.sending = saved_sending;
                        st.load_epoch_keys(gid)?;
                        Ok(())
                    })(),
                );
                return Err(err);
            }
        };

        // Deferred side effects emitted ONLY AFTER the outer savepoint committed cleanly.
        self.finish_forget_mem(st, gid, plan);
        if members_len > 1 {
            st.carrier_out.push(CarrierOp::AbortOutboxWorkers(gid.to_vec()));
        }
        st.carrier_out.push(CarrierOp::ForgetGroup(gid.to_vec()));
        if wrote_terminal {
            st.carrier_out.push(CarrierOp::DrainTerminalOutbox);
        }
        emit_removed_notification(st, gid, notification);
        for child in children {
            self.work.send(Work::Duties(child)).ok();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::{Node, test_support::TestNet};
    use lmk_core::provider::SqliteProvider;
    use serde_json::json;

    /// F48: if SQLite fails mid-`forget()` (even on the very last write after prefix deletes and `mls.delete`),
    /// the savepoint rolls back every mutation, preserves in-memory group state, and keeps restart reload intact.
    #[tokio::test(flavor = "multi_thread")]
    async fn f48_forget_rolls_back_savepoint_and_preserves_group_on_sqlite_error() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("node.db");
        let net = TestNet::new();
        let (node, _events) = Node::start(SqliteProvider::open(&db_path).unwrap(), net.config(1)).await.unwrap();
        let gid = node.create(net.settings()).unwrap();
        let msg_id = node.send(&gid.0, &json!({ "type": "message", "content": "persist-across-rollback" }), None).await.unwrap();

        // Inject a trigger on `lmk` (the `SqliteProvider` KV table) that aborts the final `put(b"node/groups", ...)`
        // write inside `forget()` after all prefix deletes and `mls.delete()` have already executed.
        let trigger_conn = rusqlite::Connection::open(&db_path).unwrap();
        trigger_conn
            .execute_batch(
                "CREATE TRIGGER fail_node_groups_write
                 BEFORE INSERT ON lmk
                 WHEN NEW.key = X'6e6f64652f67726f757073'
                 BEGIN
                     SELECT RAISE(ABORT, 'injected forget failure');
                 END;",
            )
            .unwrap();

        {
            let mut st = node.inner.lock();
            // Seed non-persisted runtime state on `G` (evict, retry lanes, pull timestamps, timers) to prove
            // `forget()` rollback preserves the full `G` rather than rebuilding a blank `G::new(...)`.
            {
                let g = st.group_mut(&gid.0).unwrap();
                g.evict.mark_drained(1, 0, "https://test.example", crate::carrier::GenToken::test_dummy());
                g.intro.mark_dirty();
                g.last_pull_started_mono.insert(0, 77_777);
                g.next_heads_check_at = 99_999;
                while g.sending.take(0, 1.0, 1_000) {}
            }
            let err = node.inner.forget(&mut st, &gid.0).unwrap_err();
            assert!(
                format!("{err:#}").contains("injected forget failure"),
                "expected injected SQLite failure, got: {err:#}"
            );
            let g = st.groups.get_mut(&gid.0).expect("in-memory group must be restored on savepoint rollback");
            assert!(g.evict.is_drained(1, 0), "evict state must survive forget() rollback");
            assert!(g.intro.is_dirty(), "intro retry lane must survive forget() rollback");
            assert_eq!(g.last_pull_started_mono.get(&0), Some(&77_777), "pull timestamps must survive forget() rollback");
            assert_eq!(g.next_heads_check_at, 99_999, "next_heads_check_at must survive forget() rollback");
            assert!(!g.sending.take(0, 1.0, 1_000), "sending bucket state must survive forget() rollback");
            assert!(st.record(&gid.0, &msg_id.0).unwrap().is_some(), "message record must survive rollback");
        }

        trigger_conn.execute_batch("DROP TRIGGER fail_node_groups_write;").unwrap();
        drop(trigger_conn);
        node.shutdown().await.unwrap();

        // Reopen from disk to prove zero partial deletes were committed.
        let (reopened, _events) = Node::start(SqliteProvider::open(&db_path).unwrap(), net.config(1)).await.unwrap();
        assert!(reopened.groups().contains(&gid), "group must reload cleanly after rollback");
        assert!(reopened.message(&gid.0, &msg_id.0).unwrap().is_some(), "message must reload cleanly after rollback");
        reopened.shutdown().await.unwrap();
    }

    /// Round 2 Astra M9: `forget_db_in()` MUST propagate `delete_key_package` SQLite errors through the outer
    /// savepoint instead of ignoring them and deleting `node/joining/*` with orphaned private key package material!
    #[tokio::test(flavor = "multi_thread")]
    async fn r2_astra_m9_forget_rolls_back_on_key_package_delete_error() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("node.db");
        let net = TestNet::new();
        let (node, _) = Node::start(SqliteProvider::open(&db_path).unwrap(), net.config(1)).await.unwrap();
        let gid = node.create(net.settings()).unwrap();
        // Stop background tasks before seeding a synthetic PendingJoin for `gid` so `resume()` does not cancel it.
        node.inner.carrier.shutdown();
        let tasks: Vec<_> = node.inner.tasks.lock().unwrap().drain(..).collect();
        for t in tasks {
            t.abort();
            let _ = t.await;
        }

        // Seed a genuine OpenMLS KeyPackage + matching `PendingJoin` for `gid`.
        let secret_hash = [0x5Au8; 32];
        {
            let mut st = node.inner.lock();
            let kp = st.session.key_package(&st.provider).unwrap();
            let pj = crate::admission::PendingJoin {
                secret: [0x11; 16],
                domain: net.domain.clone(),
                service_key: [0x22; 32],
                group: gid.0.clone().try_into().unwrap(),
                by: [0x33; 32],
                joined: 0,
                invite_pk: [0x44; 32],
                carrier_url: format!("https://{}", net.domain),
                key_package: lmk_proto::Bytes(kp),
                key_package_ref: [0x55; 32],
                joiner_eph_sk: [0x66; 32],
                joiner_eph_pk: [0x77; 32],
                join_req_tag: [0x88; 32],
                join_resp_tag: [0x99; 32],
                leave: None,
                expires: lmk_proto::clock::corrected() + 600_000,
                created_local_ms: crate::now(),
            };
            crate::put(&st.provider, &crate::admission::joining_key(&secret_hash), &pj).unwrap();
            st.pending_joins.insert(secret_hash, pj);
        }

        // Inject SQLite abort on DELETE from `openmls_key_packages`.
        let trigger_conn = rusqlite::Connection::open(&db_path).unwrap();
        trigger_conn
            .execute_batch(
                "CREATE TRIGGER fail_kp_delete
                 BEFORE DELETE ON openmls_key_packages
                 BEGIN
                     SELECT RAISE(ABORT, 'injected key package delete failure');
                 END;",
            )
            .unwrap();

        {
            let mut st = node.inner.lock();
            let err = node.inner.forget(&mut st, &gid.0).unwrap_err();
            assert!(
                format!("{err:#}").contains("injected key package delete failure"),
                "Astra M9: expected key_package delete error to propagate, got: {err:#}"
            );
            assert!(st.groups.contains_key(&gid.0), "group must remain in memory after rollback");
            assert!(st.pending_joins.contains_key(&secret_hash), "PendingJoin must remain in memory after rollback");
            assert!(
                st.provider.get(&crate::admission::joining_key(&secret_hash)).unwrap().is_some(),
                "node/joining/ row must survive savepoint rollback"
            );
        }

        // Drop trigger -> forget now succeeds cleanly and deletes both KeyPackage and joining record.
        trigger_conn.execute_batch("DROP TRIGGER fail_kp_delete;").unwrap();
        drop(trigger_conn);
        {
            let mut st = node.inner.lock();
            node.inner.forget(&mut st, &gid.0).unwrap();
            assert!(!st.groups.contains_key(&gid.0));
            assert!(!st.pending_joins.contains_key(&secret_hash));
        }

        node.shutdown().await.unwrap();
    }

    /// Round 11 Astra M2 / Neon L2: If `load_notify_messages` fails right after `forget_with_removed()` commits,
    /// `gone_checked()` MUST reset `st.notifications_replayed = false` so `polling` automatically replays
    /// `Event::Removed` (with all `final_messages`) in-process once storage reads recover, without needing a restart!
    #[tokio::test(flavor = "multi_thread")]
    async fn r11_astra_m2_neon_l2_load_notify_messages_error_retries_in_process() {
        use std::time::Duration;
        use tokio::time::{sleep, timeout};

        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("bob.db");
        let net = TestNet::new();
        let alice = Node::start(lmk_core::provider::SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1))
            .await
            .unwrap()
            .0;
        let (bob, mut bob_events) =
            Node::start(lmk_core::provider::SqliteProvider::open(&db_path).unwrap(), net.config(2)).await.unwrap();

        let gid = alice.create(net.settings()).unwrap();
        bob.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.caught_up(&gid.0).await.unwrap();
        bob.caught_up(&gid.0).await.unwrap();

        // Deliver 1 unshown message from Alice to Bob so `forget_with_removed` writes a `node/notify_msg/*` row.
        let msg_id = alice
            .send(&gid.0, &serde_json::json!({ "type": "message", "content": "r11-m2-final" }), None)
            .await
            .unwrap();
        timeout(Duration::from_secs(10), async {
            while !bob.messages(&gid.0).unwrap().iter().any(|m| m.id == msg_id) {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("Bob must deliver Alice's message");
        assert!(bob.inner.read_state().notifications_replayed);

        // Save the original payload on an AFTER INSERT trigger and corrupt `node/notify_msg/*` once so the forget
        // savepoint commits cleanly while the immediate `load_notify_messages` read fails!
        let side = rusqlite::Connection::open(&db_path).unwrap();
        side.execute_batch(
            "CREATE TABLE saved_notify_msg (key BLOB PRIMARY KEY, value BLOB NOT NULL);
             CREATE TRIGGER corrupt_notify_msg_once
             AFTER INSERT ON lmk
             WHEN substr(NEW.key, 1, 16) = X'6e6f64652f6e6f746966795f6d73672f'
             BEGIN
                 INSERT OR REPLACE INTO saved_notify_msg (key, value) VALUES (NEW.key, NEW.value);
                 UPDATE lmk SET value = X'7b626164' WHERE key = NEW.key;
             END;",
        )
        .unwrap();

        // Trigger `gone_checked` directly -> savepoint commits, `load_notify_messages` fails, `notifications_replayed`
        // MUST be reset to `false`!
        {
            let mut st = bob.inner.lock();
            bob.inner.gone_checked(&mut st, &gid.0, None).unwrap();
            assert!(!st.groups.contains_key(&gid.0), "group must be forgotten");
            assert!(
                !st.notifications_replayed,
                "Astra R11 M2 / Neon R11 L2: load_notify_messages error MUST reset notifications_replayed = false"
            );
        }

        // Restore the valid `node/notify_msg/*` bytes and drop the trigger -> polling MUST automatically replay
        // `Event::Removed` with the unshown final message in-process without restarting Bob!
        side.execute_batch(
            "DROP TRIGGER corrupt_notify_msg_once;
             UPDATE lmk SET value = (SELECT value FROM saved_notify_msg WHERE saved_notify_msg.key = lmk.key)
             WHERE key IN (SELECT key FROM saved_notify_msg);",
        )
        .unwrap();
        drop(side);
        bob.inner.poke.notify_one();

        let removed = timeout(Duration::from_secs(5), async {
            loop {
                if let Some(crate::Event::Removed { group, final_messages, .. }) = bob_events.recv().await
                    && group == gid
                {
                    return final_messages;
                }
            }
        })
        .await
        .expect("Astra R11 M2 / Neon R11 L2: polling must replay Event::Removed in-process after read recovery");
        assert!(
            removed.iter().any(|m| m.id == msg_id),
            "replayed Event::Removed must preserve the unshown final message"
        );

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn terminal_exit_rollback_reloads_mls_and_preserves_state_and_step_mark() {
        let dir = tempfile::tempdir().unwrap();
        let alice_db = dir.path().join("alice.db");
        let net = TestNet::new();
        let (alice, _alice_events) =
            Node::start(SqliteProvider::open(&alice_db).unwrap(), net.config(1)).await.unwrap();
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;

        let parent_gid = alice.create(net.settings()).unwrap();
        bob.join(&alice.invite(&parent_gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.caught_up(&parent_gid.0).await.unwrap();
        bob.caught_up(&parent_gid.0).await.unwrap();

        let mut members = vec![alice.key(), bob.key()];
        members.sort();
        let sub_settings = lmk_proto::group::Settings {
            carrier: None,
            subgroup: Some(lmk_proto::group::Subgroup { parent: parent_gid.clone(), members }),
            ..net.settings()
        };
        let sub_gid = alice.create(sub_settings).unwrap();
        bob.join(&alice.invite(&sub_gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.caught_up(&sub_gid.0).await.unwrap();
        bob.caught_up(&sub_gid.0).await.unwrap();

        alice.inner.carrier.shutdown_and_wait().await;
        let tasks: Vec<_> = alice.inner.tasks.lock().unwrap().drain(..).collect();
        for t in &tasks {
            t.abort();
        }
        for t in tasks {
            let _ = t.await;
        }

        let trigger_conn = rusqlite::Connection::open(&alice_db).unwrap();
        trigger_conn
            .execute_batch(
                "CREATE TRIGGER fail_terminal_exit_groups
                 BEFORE INSERT ON lmk
                 WHEN NEW.key = X'6e6f64652f67726f757073'
                 BEGIN
                     SELECT RAISE(ABORT, 'injected terminal_exit groups failure');
                 END;",
            )
            .unwrap();

        {
            let mut st = alice.inner.lock();
            {
                let g = st.group_mut(&sub_gid.0).unwrap();
                g.evict.mark_drained(2, 0, "https://test.example", crate::carrier::GenToken::test_dummy());
                g.intro.mark_dirty();
                g.last_pull_started_mono.insert(0, 55_555);
                g.next_heads_check_at = 88_888;
                while g.sending.take(0, 1.0, 1_000) {}
            }
            st.warn(None, "pre-terminal-exit-warning".into());
            st.carrier_out.push(crate::carrier::CarrierOp::SyncSubscriptions);
            st.scrub = true;

            let err = alice.inner.terminal_exit(&mut st, &sub_gid.0).unwrap_err();
            assert!(format!("{err:#}").contains("injected terminal_exit groups failure"), "got: {err:#}");

            assert_eq!(st.events.len(), 1, "StepMark must truncate terminal_exit events on rollback");
            assert_eq!(st.carrier_out.len(), 1, "StepMark must preserve pre-call carrier_out");
            assert!(st.scrub, "StepMark must preserve pre-call scrub");
            let g = st.groups.get_mut(&sub_gid.0).expect("subgroup G must remain in st.groups on rollback");
            assert!(g.mls.active(), "reloaded mls must remain active");
            assert_eq!(g.mls.members().len(), 2);
            assert!(g.evict.is_drained(2, 0), "evict state must survive terminal_exit rollback");
            assert!(g.intro.is_dirty(), "intro state must survive terminal_exit rollback");
            assert_eq!(g.last_pull_started_mono.get(&0), Some(&55_555));
            assert_eq!(g.next_heads_check_at, 88_888);
            assert!(!g.sending.take(0, 1.0, 1_000), "sending bucket must survive terminal_exit rollback");
        }

        trigger_conn.execute_batch("DROP TRIGGER fail_terminal_exit_groups;").unwrap();
        drop(trigger_conn);
        {
            let mut st = alice.inner.lock();
            alice.inner.terminal_exit(&mut st, &sub_gid.0).unwrap();
            assert!(!st.groups.contains_key(&sub_gid.0));
            assert!(st.events.iter().any(|ev| matches!(ev, crate::Event::Removed { group, .. } if *group == sub_gid)));
        }

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn gone_and_terminal_exit_match_into_event_live_and_replayed() {
        use std::time::Duration;
        use tokio::time::{sleep, timeout};

        let net = TestNet::new();
        let (alice, _alice_events) =
            Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap();
        let (bob, _bob_events) =
            Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap();

        // Part A: `gone_checked` live Event::Removed matches PersistedNotification::into_event replay.
        let gid = alice.create(net.settings()).unwrap();
        bob.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.caught_up(&gid.0).await.unwrap();
        bob.caught_up(&gid.0).await.unwrap();

        let bob_msg = bob.send(&gid.0, &json!({ "type": "message", "content": "bob-orig" }), None).await.unwrap();
        timeout(Duration::from_secs(10), async {
            while !alice.messages(&gid.0).unwrap().iter().any(|m| m.id == bob_msg) {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        let alice_reply = alice
            .send(&gid.0, &json!({ "type": "message", "content": "alice-reply" }), Some(&bob_msg.0))
            .await
            .unwrap();
        timeout(Duration::from_secs(10), async {
            while !bob.messages(&gid.0).unwrap().iter().any(|m| m.id == alice_reply) {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();

        // Also create a subgroup for Part B (`terminal_exit`) before calling `gone_checked` on `gid` (or use a second parent).
        let mut members = vec![alice.key(), bob.key()];
        members.sort();
        let sub_settings = lmk_proto::group::Settings {
            carrier: None,
            subgroup: Some(lmk_proto::group::Subgroup { parent: gid.clone(), members }),
            ..net.settings()
        };
        let sub_gid = alice.create(sub_settings).unwrap();
        bob.join(&alice.invite(&sub_gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.caught_up(&sub_gid.0).await.unwrap();
        bob.caught_up(&sub_gid.0).await.unwrap();

        let sub_bob_msg = bob
            .send(&sub_gid.0, &json!({ "type": "message", "content": "sub-bob-orig" }), None)
            .await
            .unwrap();
        timeout(Duration::from_secs(10), async {
            while !alice.messages(&sub_gid.0).unwrap().iter().any(|m| m.id == sub_bob_msg) {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        let sub_alice_reply = alice
            .send(&sub_gid.0, &json!({ "type": "message", "content": "sub-alice-reply" }), Some(&sub_bob_msg.0))
            .await
            .unwrap();
        timeout(Duration::from_secs(10), async {
            while !bob.messages(&sub_gid.0).unwrap().iter().any(|m| m.id == sub_alice_reply) {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();

        // Stop Bob's background tasks so `Step::drop` emits cleanly without racing `polling`.
        bob.inner.carrier.shutdown_and_wait().await;
        let tasks: Vec<_> = bob.inner.tasks.lock().unwrap().drain(..).collect();
        for t in &tasks {
            t.abort();
        }
        for t in tasks {
            let _ = t.await;
        }

        let assert_live_matches_persisted = |st: &crate::State, target_gid: &[u8], expected_reply_id: &lmk_proto::Bytes, expect_parent: Option<&lmk_proto::Bytes>| -> u64 {
            let live_idx = st
                .events
                .iter()
                .rposition(|ev| matches!(ev, crate::Event::Removed { group, .. } if group.0 == target_gid))
                .expect("live Event::Removed must be queued");
            let live = &st.events[live_idx];
            let crate::Event::Removed {
                event_id,
                group,
                by,
                not_kept,
                leave,
                parent,
                final_messages,
                final_reply_to_me,
            } = live
            else {
                unreachable!()
            };
            assert!(*event_id > 0);
            assert_eq!(parent.as_ref(), expect_parent);
            assert!(!final_messages.is_empty(), "expected unshown final_messages");
            assert!(final_reply_to_me.contains(expected_reply_id), "expected final_reply_to_me");

            let raw = st
                .provider
                .get(&crate::carrier::notify_key(*event_id))
                .unwrap()
                .expect("PersistedNotification must exist in SQLite");
            let persisted: crate::sending::PersistedNotification = serde_json::from_slice(&raw).unwrap();
            let replayed = persisted.into_event(&st.provider).unwrap();
            let crate::Event::Removed {
                event_id: r_eid,
                group: r_group,
                by: r_by,
                not_kept: r_not_kept,
                leave: r_leave,
                parent: r_parent,
                final_messages: r_final_messages,
                final_reply_to_me: r_final_reply_to_me,
            } = &replayed
            else {
                panic!("expected Event::Removed from into_event");
            };
            assert_eq!(r_eid, event_id);
            assert_eq!(r_group, group);
            assert_eq!(r_by.as_ref().map(|m| &m.key), by.as_ref().map(|m| &m.key));
            assert_eq!(r_not_kept, not_kept);
            assert_eq!(r_leave.is_some(), leave.is_some());
            assert_eq!(r_parent, parent);
            assert_eq!(r_final_messages.len(), final_messages.len());
            assert_eq!(r_final_messages[0].id, final_messages[0].id);
            assert_eq!(r_final_messages[0].payload, final_messages[0].payload);
            assert_eq!(r_final_reply_to_me, final_reply_to_me);
            assert_eq!(format!("{live:?}"), format!("{replayed:?}"));
            *event_id
        };

        let sub_eid = {
            let mut st = bob.inner.lock();
            bob.inner.terminal_exit(&mut st, &sub_gid.0).unwrap();
            assert_live_matches_persisted(&st, &sub_gid.0, &sub_alice_reply, Some(&gid))
        };
        assert!(bob.inner.read_state().emitted_notify_ids.contains(&sub_eid));

        let gone_eid = {
            let mut st = bob.inner.lock();
            bob.inner.gone_checked(&mut st, &gid.0, None).unwrap();
            assert_live_matches_persisted(&st, &gid.0, &alice_reply, None)
        };
        assert!(bob.inner.read_state().emitted_notify_ids.contains(&gone_eid));

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }
}
