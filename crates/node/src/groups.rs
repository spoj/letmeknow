//! Changing a group: commits built on its current epoch with consensus-bound single carrier URL and per-removed-member
//! `final_seqs`, retried until one wins (`commit`), and leaving the group behind with an atomic SQLite prefix scrub.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail, ensure};
use lmk_core::group::{Change, Group};
use lmk_core::provider::SqliteProvider;
use lmk_membership::{Expired, Refused};
use lmk_proto::Bytes;
use lmk_proto::group::{Carrier, Control, Service, Settings};

use crate::carrier::{
    CarrierOp, cursor_prefix, epoch_prefix, invite_sk_prefix, notify_key, notify_msg_key,
    outbox_meta_prefix, outbox_wire_prefix, quota_prefix, send_failed_prefix,
};
use crate::held::unopened_prefix;
use crate::logs::Log;
use crate::sending::{PersistedNotification, alloc_notify_id_in};
use crate::{G, Inner, Leave, Member, State, rec_key, reload_or_abort, resolve_savepoint};

const COMMIT_TRIES: u32 = 5;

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
    /// Desired consensus-bound single carrier URL for automatic adoption commits on `gid`:
    /// - Non-admins never move the carrier (returns `g.mls.carrier()`).
    /// - `Carrier::Mailbox { url }`: `url`.
    /// - `Carrier::Directory`: requires a live-verified `dir_carriers[(domain, service_key)]` entry newer than
    ///   `g.last_carrier_change_mono` on `MonoClock`.
    pub(crate) fn desired_carrier_for_adoption(&self, gid: &[u8]) -> Result<String> {
        let g = self.group(gid)?;
        if !g.mls.admin(self.me()) {
            return Ok(g.mls.carrier().to_owned());
        }
        let settings = g.mls.settings();
        match &settings.carrier {
            Carrier::Mailbox { url, .. } => Ok(url.clone()),
            Carrier::Directory => {
                if let Service::Serve { domain, key, .. } = &settings.membership
                    && let Ok(key_arr) = <[u8; 32]>::try_from(key.0.as_slice())
                    && let Some(dc) = self.dir_carriers.get(&(domain.clone(), key_arr))
                    && dc.verified_mono > 0
                    && dc.verified_mono > g.last_carrier_change_mono
                {
                    return Ok(dc.url.clone());
                }
                Ok(g.mls.carrier().to_owned())
            }
            Carrier::Newer(_) => Ok(g.mls.carrier().to_owned()),
        }
    }

    /// Resolves `Change.carrier` for a commit on `gid`, accounting for an optional `Settings` change.
    /// Non-admins and carrier-neutral `Settings` edits always retain `g.mls.carrier()`.
    pub(crate) fn commit_carrier(&self, gid: &[u8], next_settings: Option<&Settings>) -> Result<String> {
        let g = self.group(gid)?;
        if !g.mls.admin(self.me()) {
            return Ok(g.mls.carrier().to_owned());
        }
        let Some(next) = next_settings else {
            return self.desired_carrier_for_adoption(gid);
        };
        if next.carrier == g.mls.settings().carrier {
            return Ok(g.mls.carrier().to_owned());
        }
        let current_dir = matches!(g.mls.settings().carrier, Carrier::Directory).then(|| g.mls.carrier());
        self.resolve_initial_carrier(next, current_dir)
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
    provider.delete_prefix(&[b"node/admitting/".as_slice(), gid, b"/"].concat())?;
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

/// Streams unshown incoming non-control payloads for `gid` directly into `node/notify_msg/<event_id_be>/<idx_be>`
/// inside the forget savepoint before `forget_db_in` deletes `node/message/<gid>/*`.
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
        st.pre_startup_outbox.retain(|(g, _, _)| g != gid);
        for (hash, _) in &plan.matching_joins {
            st.pending_joins.remove(hash);
            st.joining_retry.remove(hash);
        }
        self.committing.lock().unwrap().remove(gid);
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

    /// Forgets a removed group and persists `PersistedNotification::Removed` atomically inside the same savepoint.
    pub(crate) fn gone_checked(&self, st: &mut State, gid: &[u8], by: Option<Member>) -> Result<()> {
        let inactive = match st.groups.get(gid) {
            Some(g) => !g.mls.active(),
            None => return Ok(()),
        };
        if inactive {
            // Retry final delivery for a self-removed group before forgetting its held records.
            self.deliver_ready_unconditional(st, gid)?;
        }
        let Some(g) = st.groups.get(gid) else { return Ok(()) };
        let leave = match g.mls.joined(st.me()) {
            Some(joined) if by.is_none() && st.logs[&g.rec.log.0].lapsed.is_some() => {
                let sig = g.mls.leave(&st.session).expect("a member signs its leave");
                Some(Leave { group: Bytes(gid.to_vec()), key: Bytes(st.me().to_vec()), joined, sig })
            }
            _ => None,
        };
        let not_kept = st.not_kept(gid)?;
        let rm = RemovedNotificationData { by, not_kept, leave };
        let notification = self
            .forget_with_removed(st, gid, Some(rm))?
            .expect("Removed notification builds PersistedNotification");
        emit_removed_notification(st, gid, notification);
        Ok(())
    }

    pub(crate) fn gone(&self, st: &mut State, gid: &[u8], by: Option<Member>) {
        if let Err(error) = self.gone_checked(st, gid, by) {
            st.warn(Some(gid), format!("{error:#}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::test_support::{
        TestNet, dummy_pending_join, eventually, exec_sql, msg, shutdown_all, stop_node_tasks, wait_event,
    };

    /// If SQLite fails mid-`forget()`, the savepoint rolls back every mutation, preserves full in-memory `G`, and
    /// keeps restart reload intact.
    #[tokio::test(flavor = "multi_thread")]
    async fn f48_forget_rolls_back_savepoint_and_preserves_group_on_sqlite_error() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("node.db");
        let net = TestNet::new();
        let node = net.start_db(&db_path, 1).await.0;
        let gid = node.create(net.settings()).unwrap();
        let msg_id = node.send(&gid.0, &msg("persist-across-rollback"), None).await.unwrap();

        exec_sql(&db_path, "CREATE TRIGGER fail_node_groups_write BEFORE INSERT ON lmk WHEN NEW.key = X'6e6f64652f67726f757073' BEGIN SELECT RAISE(ABORT, 'injected forget failure'); END;");
        {
            let mut st = node.inner.lock();
            {
                let g = st.group_mut(&gid.0).unwrap();
                g.evict.mark_drained(1, 0, "https://test.example", crate::carrier::GenToken::test_dummy());
                g.last_pull_started_mono.insert(0, 77_777);
                g.next_heads_check_at = 99_999;
                while g.sending.take(0, 1.0, 1_000) {}
            }
            assert!(format!("{:#}", node.inner.forget(&mut st, &gid.0).unwrap_err()).contains("injected forget failure"));
            let g = st.groups.get_mut(&gid.0).expect("in-memory group restored");
            assert!(g.evict.is_drained(1, 0) && g.last_pull_started_mono.get(&0) == Some(&77_777) && g.next_heads_check_at == 99_999 && !g.sending.take(0, 1.0, 1_000));
            assert!(st.record(&gid.0, &msg_id.0).unwrap().is_some());
        }

        exec_sql(&db_path, "DROP TRIGGER fail_node_groups_write;");
        node.shutdown().await.unwrap();

        let reopened = net.start_db(&db_path, 1).await.0;
        assert!(reopened.groups().contains(&gid) && reopened.message(&gid.0, &msg_id.0).unwrap().is_some());
        reopened.shutdown().await.unwrap();
    }

    /// `forget_db_in()` propagates `delete_key_package` SQLite errors through the outer savepoint.
    #[tokio::test(flavor = "multi_thread")]
    async fn r2_astra_m9_forget_rolls_back_on_key_package_delete_error() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("node.db");
        let net = TestNet::new();
        let node = net.start_db(&db_path, 1).await.0;
        let gid = node.create(net.settings()).unwrap();
        stop_node_tasks(&node).await;

        let secret_hash = [0x5Au8; 32];
        {
            let mut st = node.inner.lock();
            let kp = st.session.key_package(&st.provider).unwrap();
            let pj = dummy_pending_join(&net.domain, gid.0.clone().try_into().unwrap(), net.default_url(), kp, [0x55; 32]);
            crate::put(&st.provider, &crate::admission::joining_key(&secret_hash), &pj).unwrap();
            st.pending_joins.insert(secret_hash, pj);
        }

        exec_sql(&db_path, "CREATE TRIGGER fail_kp_delete BEFORE DELETE ON openmls_key_packages BEGIN SELECT RAISE(ABORT, 'injected key package delete failure'); END;");
        {
            let mut st = node.inner.lock();
            assert!(format!("{:#}", node.inner.forget(&mut st, &gid.0).unwrap_err()).contains("injected key package delete failure"));
            assert!(st.groups.contains_key(&gid.0) && st.pending_joins.contains_key(&secret_hash));
            assert!(st.provider.get(&crate::admission::joining_key(&secret_hash)).unwrap().is_some());
        }
        exec_sql(&db_path, "DROP TRIGGER fail_kp_delete;");
        {
            let mut st = node.inner.lock();
            node.inner.forget(&mut st, &gid.0).unwrap();
            assert!(!st.groups.contains_key(&gid.0) && !st.pending_joins.contains_key(&secret_hash));
        }
        node.shutdown().await.unwrap();
    }

    /// If `load_notify_messages` fails right after `forget_with_removed()` commits, `gone_checked()` resets
    /// `st.notifications_replayed = false` so `polling` automatically replays `Event::Removed` in-process on recovery.
    #[tokio::test(flavor = "multi_thread")]
    async fn r11_astra_m2_neon_l2_load_notify_messages_error_retries_in_process() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("bob.db");
        let net = TestNet::new();
        let alice = net.start_mem(1).await.0;
        let (bob, mut bob_events) = net.start_db(&db_path, 2).await;
        let gid = net.join_pair(&alice, &bob).await;

        let msg_id = alice.send(&gid.0, &msg("r11-m2-final"), None).await.unwrap();
        eventually("Bob delivers msg", Duration::from_secs(10), || bob.messages(&gid.0).unwrap().iter().any(|m| m.id == msg_id)).await;
        assert!(bob.inner.read_state().notifications_replayed);

        exec_sql(&db_path,
            "CREATE TABLE saved_notify_msg (key BLOB PRIMARY KEY, value BLOB NOT NULL);
             CREATE TRIGGER corrupt_notify_msg_once AFTER INSERT ON lmk
             WHEN substr(NEW.key, 1, 16) = X'6e6f64652f6e6f746966795f6d73672f'
             BEGIN
                 INSERT OR REPLACE INTO saved_notify_msg (key, value) VALUES (NEW.key, NEW.value);
                 UPDATE lmk SET value = X'7b626164' WHERE key = NEW.key;
             END;");
        {
            let mut st = bob.inner.lock();
            bob.inner.gone_checked(&mut st, &gid.0, None).unwrap();
            assert!(!st.groups.contains_key(&gid.0) && !st.notifications_replayed);
        }
        exec_sql(&db_path,
            "DROP TRIGGER corrupt_notify_msg_once;
             UPDATE lmk SET value = (SELECT value FROM saved_notify_msg WHERE saved_notify_msg.key = lmk.key)
             WHERE key IN (SELECT key FROM saved_notify_msg);");
        bob.inner.poke.notify_one();

        let removed = wait_event(&mut bob_events, Duration::from_secs(5), |ev| match ev {
            crate::Event::Removed { group, final_messages, .. } if group == gid => Some(final_messages),
            _ => None,
        }).await;
        assert!(removed.iter().any(|m| m.id == msg_id));
        shutdown_all([alice, bob]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn gone_matches_into_event_live_and_replayed() {
        let net = TestNet::new();
        let (alice, bob) = (net.start_mem(1).await.0, net.start_mem(2).await.0);
        let gid = net.join_pair(&alice, &bob).await;

        let bob_msg = bob.send(&gid.0, &msg("bob-orig"), None).await.unwrap();
        eventually("Alice got bob_msg", Duration::from_secs(10), || alice.messages(&gid.0).unwrap().iter().any(|m| m.id == bob_msg)).await;
        let alice_reply = alice.send(&gid.0, &msg("alice-reply"), Some(&bob_msg.0)).await.unwrap();
        eventually("Bob got alice_reply", Duration::from_secs(10), || bob.messages(&gid.0).unwrap().iter().any(|m| m.id == alice_reply)).await;
        stop_node_tasks(&bob).await;

        let gone_eid = {
            let mut st = bob.inner.lock();
            bob.inner.gone_checked(&mut st, &gid.0, None).unwrap();
            let live = st.events.iter().rev().find(|ev| matches!(ev, crate::Event::Removed { group, .. } if *group == gid)).expect("live Event::Removed");
            let crate::Event::Removed { event_id, final_messages, final_reply_to_me, .. } = live else { unreachable!() };
            assert!(*event_id > 0 && !final_messages.is_empty() && final_reply_to_me.contains(&alice_reply));

            let raw = st.provider.get(&crate::carrier::notify_key(*event_id)).unwrap().unwrap();
            let replayed = serde_json::from_slice::<crate::sending::PersistedNotification>(&raw).unwrap().into_event(&st.provider).unwrap();
            assert_eq!(format!("{live:?}"), format!("{replayed:?}"));
            *event_id
        };
        assert!(bob.inner.read_state().emitted_notify_ids.contains(&gone_eid));
        shutdown_all([alice, bob]).await;
    }
}
