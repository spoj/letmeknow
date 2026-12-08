//! A group's duties, each derived from committed records and idempotent: a pass runs at the log's head after each
//! advance, at start, at this session's next update, and one that failed again after `RETRY`. It drops what the group
//! kept past H (preserving records that still have a pending `outbox_meta` row, and scrubbing expired invite secret
//! keys), recovers ordinary `Control::Leave` if failed closed or aged past `PAST_EPOCHS = 1`, runs 1 bounded
//! `PullCurrent` (`<= 5 s`) before scheduled update commits, and commits at most once with every Remove due and this
//! session's update (including directory carrier adoption and sender self-rotation at `1_500` msgs / `48 MiB`).

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use lmk_core::group::Change;
use lmk_proto::Bytes;
use lmk_proto::clock::corrected;
use lmk_proto::group::Control;
use lmk_proto::peer::Seqs;
use lmk_proto::ranges::Ranges;
use sha2::{Digest, Sha256};
use tokio::time::sleep;

use crate::carrier::{CarrierOp, invite_sk_key, outbox_meta_key, send_failed_prefix};
use crate::held::{MAX_CONTROL_LOST_AUTHORS, MAX_CONTROL_LOST_RANGES, delivered_key};
use crate::logs::LAPSE_WAIT;
use crate::reading::commit_key;
use crate::sending::{PersistedSendFailed, SELF_ROTATE_EPOCH_BYTES, SELF_ROTATE_EPOCH_SEQS};
use crate::{G, Inner, SendError, State, Work, days, get, hex, now};

/// How soon a pass runs again after it failed, as while the service is down.
const RETRY: u64 = 10 * 60 * 1000;
/// Total budget for the optional retained-epoch dropbox pull before a scheduled update commit (`5 s`).
const UPDATE_PULL_TIMEOUT: Duration = Duration::from_secs(5);

/// T, in milliseconds, for a group of `members` whose settings name `update` seconds: that, times the members past 24
/// over 24, up to three times that.
pub(crate) fn interval(update: u32, members: usize) -> u64 {
    update.max(1) as u64 * 1000 * (members as u64).clamp(24, 72) / 24
}

/// When the leaf of the member with key `key`, last updated at `updated`, is next due an update, in milliseconds.
pub(crate) fn next_update(updated: u64, t: u64, key: &[u8]) -> u64 {
    let offset = u64::from_be_bytes(Sha256::digest(key)[..8].try_into().unwrap()) % t;
    (updated + t - offset) / t * t + offset
}

/// When this session's update in a group is next due, if the group stirred since its last: at once for a joiner that has
/// not updated yet.
fn next(g: &G, me: &[u8]) -> u64 {
    match g.rec.updated {
        0 => 0,
        updated => next_update(updated, interval(g.mls.settings().update, g.mls.members().len()), me),
    }
}

impl State {
    /// Returns this session's current `Control::Leave` record ID iff it has not failed and is still within `{e-1, e}`.
    pub(crate) fn own_leave_live(&self, gid: &[u8], me: &[u8], joined: u64) -> Result<Option<Bytes>> {
        let g = self.group(gid)?;
        let cur_ep = g.mls.epoch();
        let Some((seq, _)) = g.left(me) else { return Ok(None) };
        Ok(self
            .record_at(gid, me, joined, seq)?
            .filter(|r| !r.send_failed && r.header.epoch.saturating_add(1) >= cur_ep)
            .map(|r| r.id))
    }

    /// Drops what the group kept past H: delivered messages (skipping any own record whose `outbox_meta` row is still
    /// pending!), commit entries, invites, expired `node/invite_sk/*` records, earlier logs, and ended memberships.
    pub(crate) fn expire(&mut self, gid: &[u8]) -> Result<()> {
        let now_local = now();
        let now_corrected = corrected();
        let carry_ms = days(self.group(gid)?.mls.settings().carry);
        let before = now_local.saturating_sub(carry_ms);
        let before_corrected = now_corrected.saturating_sub(carry_ms);
        self.drop_earlier(gid, before_corrected)?;
        let g = self.group_mut(gid)?;
        g.rec.invites.retain(|rule| rule.expires >= before_corrected);

        // Scrub expired inviter-only `node/invite_sk/<gid>/<hash>` entries.
        let expired_sks: Vec<[u8; 32]> = self
            .invite_sks
            .iter()
            .filter(|((g, _), sk)| g == gid && sk.is_expired(now_local))
            .map(|((_, h), _)| *h)
            .collect();
        if !expired_sks.is_empty() {
            for hash in expired_sks {
                self.invite_sks.remove(&(gid.to_vec(), hash));
                self.provider.delete(&invite_sk_key(gid, &hash))?;
            }
            self.scrub = true;
            self.carrier_out.push(CarrierOp::SyncSubscriptions);
        }

        let g = self.group(gid)?;
        let members: Vec<Vec<u8>> = g.mls.members().into_iter().map(|m| m.key).collect();
        let usable: Vec<Bytes> = g
            .rec
            .invites
            .iter()
            .filter(|rule| rule.expires > now_corrected)
            .map(|rule| rule.hash.clone())
            .collect();
        let keep = |added: &lmk_core::group::Added| {
            added.at >= before || members.contains(&added.member.0) || usable.contains(&added.invite)
        };
        self.groups.get_mut(gid).unwrap().mls.forget_added(&self.provider, keep)?;
        let g = self.group_mut(gid)?;
        let (old, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut g.rec.commits).into_iter().partition(|(_, at)| *at < before);
        g.rec.commits = kept;
        for (epoch, _) in old {
            self.provider.delete(&commit_key(gid, epoch))?;
        }
        let me = self.me().to_vec();
        let rec = &self.group(gid)?.rec;
        let (start, last) = (rec.first.max(1), rec.index);
        let mut first = last + 1;
        for index in start..=last {
            if let Some(id) = get::<Bytes>(&self.provider, &delivered_key(gid, index))?
                && let Some(record) = self.record(gid, &id.0)?
            {
                if record.delivered.as_ref().is_some_and(|d| d.at >= before) {
                    first = first.min(index);
                    break;
                }
                let h = &record.header;
                // Never delete a record while a matching `outbox_meta` row is still pending upload!
                if h.author.0 == me
                    && self.provider.get(&outbox_meta_key(gid, h.epoch, h.seq))?.is_some()
                {
                    first = first.min(index);
                    continue;
                }
                self.unstore(gid, &record)?;
                self.scrub = true;
            }
        }
        let g = self.group_mut(gid)?;
        g.rec.first = first;
        // Prune persisted `node/send_failed/<gid>/*` entries past H retention.
        for (raw_key, val) in self.provider.list_prefix(&send_failed_prefix(gid))? {
            if let Ok(entry) = serde_json::from_slice::<PersistedSendFailed>(&val)
                && entry.at < before
            {
                self.provider.delete(&raw_key)?;
                self.scrub = true;
            }
        }
        let g = self.group_mut(gid)?;
        let unopened_authors: Vec<(Bytes, u64)> = g.unopened_meta.keys().map(|(k, j, _)| (k.clone(), *j)).collect();
        g.rec.authors.retain(|a| {
            !a.ended
                || a.ended_at >= before
                || a.held != a.delivered
                || unopened_authors.iter().any(|(k, j)| *k == a.key && *j == a.joined)
        });
        self.save(gid)
    }
}

/// What a pass commits on the group as it stands, if anything: the Removes due (gating remote `Control::Leave`
/// removals on `seq == 0 || author.delivered.contains(seq)`), and this session's update (including leaf updates,
/// periodic T updates, directory carrier adoption, and sender self-rotation at `1_500` msgs / `48 MiB`).
fn due(st: &State, g: &G) -> Result<Option<Change>> {
    let gid = g.mls.id();
    let me = st.me();
    let admin = g.mls.admin(me);
    let mut change = Change::default();
    let members = g.mls.members();
    for m in members.iter().filter(|m| m.key != me) {
        let ready = |seq: &u64| *seq == 0 || g.current(&m.key).is_some_and(|a| a.delivered.contains(*seq));
        match g.left(&m.key).filter(|(seq, _)| ready(seq)) {
            Some((_, sig)) if admin || g.mls.left(&m.key, &sig.0) => {
                if !change.remove.contains(&m.index) {
                    change.remove.push(m.index);
                }
                change.left.push(sig.clone());
            }
            _ => {}
        }
    }
    let Some(own) = members.iter().find(|m| m.index == g.mls.own_index()) else { return Ok(None) };
    let leaf = st.session.leaf.clone();
    let epoch = g.mls.epoch();
    let desired = if admin && g.last_carrier_proposal_epoch != Some(epoch) {
        st.desired_carrier_for_adoption(gid)?
    } else {
        g.mls.carrier().to_owned()
    };
    let carrier_update = admin && desired != g.mls.carrier();
    if carrier_update {
        change.carrier = desired;
    }
    let self_rotate = g.self_rotate
        || (g.rec.own_epoch_state.0 == epoch
            && (g.rec.own_epoch_state.1 >= SELF_ROTATE_EPOCH_SEQS
                || g.rec.own_epoch_state.3 >= SELF_ROTATE_EPOCH_BYTES));
    let update = own.leaf != leaf
        || (g.rec.stirred && now() >= next(g, me))
        || carrier_update
        || self_rotate;
    Ok((update || !change.remove.is_empty()).then_some(Change { leaf: Some(leaf), ..change }))
}

/// Splits the leading valid `Control::Lost` chunk off `pending`, enforcing receiver limits
/// (`MAX_CONTROL_LOST_AUTHORS` entries and `MAX_CONTROL_LOST_RANGES` ranges per entry).
pub(crate) fn split_lost_chunk(pending: &[Seqs]) -> (Vec<Seqs>, Vec<Seqs>) {
    let mut chunk: Vec<Seqs> = Vec::new();
    let mut remainder: Vec<Seqs> = Vec::new();
    for entry in pending {
        let ranges = entry.seqs.ranges();
        if ranges.is_empty() {
            continue;
        }
        if chunk.len() >= MAX_CONTROL_LOST_AUTHORS {
            remainder.push(entry.clone());
            continue;
        }
        if ranges.len() <= MAX_CONTROL_LOST_RANGES {
            chunk.push(entry.clone());
        } else {
            let mut head = Ranges::default();
            for &(lo, hi) in &ranges[..MAX_CONTROL_LOST_RANGES] {
                head = head.union(&Ranges::range(lo, hi));
            }
            let mut tail = Ranges::default();
            for &(lo, hi) in &ranges[MAX_CONTROL_LOST_RANGES..] {
                tail = tail.union(&Ranges::range(lo, hi));
            }
            chunk.push(Seqs { key: entry.key.clone(), joined: entry.joined, seqs: head });
            remainder.push(Seqs { key: entry.key.clone(), joined: entry.joined, seqs: tail });
        }
    }
    (chunk, remainder)
}

impl Inner {
    /// Runs a pass of a group's duties; if one runs, another once it ends.
    pub(crate) fn duties(self: &Arc<Self>, gid: &[u8]) {
        {
            let mut passing = self.passing.lock().unwrap();
            if let Some(again) = passing.get_mut(gid) {
                *again = true;
                return;
            }
            passing.insert(gid.to_vec(), false);
        }
        let (inner, gid) = (self.clone(), gid.to_vec());
        self.spawn(async move {
            loop {
                if let Err(error) = inner.pass(&gid).await
                    && inner.read_state().groups.contains_key(&gid)
                {
                    inner.time(&gid, now() + RETRY);
                    inner.warn(Some(&gid), format!("{error:#}"));
                }
                let mut passing = inner.passing.lock().unwrap();
                if !std::mem::take(passing.get_mut(&gid).unwrap()) {
                    passing.remove(&gid);
                    return;
                }
            }
        });
    }

    pub(crate) async fn pass(self: &Arc<Self>, gid: &[u8]) -> Result<()> {
        let (log, at) = {
            let st = self.read_state();
            let Some(g) = st.groups.get(gid) else { return Ok(()) };
            let log = &st.logs[&g.rec.log.0];
            (g.rec.log.0.clone(), log.lapsed.map_or(log.stale_at(), |(since, _)| since + LAPSE_WAIT))
        };
        if now() < at {
            self.time(gid, at);
        } else {
            if let Err(error) = self.read(&log).await {
                self.time(gid, now() + RETRY);
                tracing::debug!("reading the log {}: {error:#}", hex(&log));
                return Ok(());
            }
            let switched_log = self.read_state().groups.get(gid).is_some_and(|g| g.rec.log.0 != log);
            if switched_log
                && let Err(error) = self.read_group(gid).await
            {
                self.time(gid, now() + RETRY);
                tracing::debug!("reading group log after switch: {error:#}");
                return Ok(());
            }
            let stale = {
                let st = self.read_state();
                st.groups.get(gid).map(|g| st.logs[&g.rec.log.0].stale_at())
            };
            if let Some(at) = stale {
                self.time(gid, at);
            }
        }
        let (commit_kind, next_at) = {
            let mut st = self.lock();
            let Some(g) = st.groups.get(gid) else { return Ok(()) };
            if !g.mls.active() || !st.at_head(gid) || g.evict.is_waiting() {
                return Ok(());
            }
            if g.rec.leaving && g.mls.members().len() == 1 {
                self.gone(&mut st, gid, None);
                return Ok(());
            }
            // Re-send a fresh `Control::Leave` if `rec.leaving` and our prior Leave failed or aged past `{e-1, e}`.
            let me = st.me().to_vec();
            let resend_leave = {
                let g = st.group(gid)?;
                if g.rec.leaving && g.mls.members().len() > 1 {
                    match g.mls.joined(&me) {
                        Some(joined) if st.own_leave_live(gid, &me, joined)?.is_none() => Some(joined),
                        _ => None,
                    }
                } else {
                    None
                }
            };
            let mut leave_wait_at = u64::MAX;
            if let Some(joined) = resend_leave {
                let mono_now = st.mono_ms();
                let retry_after = st.group(gid)?.leave_retry_after;
                if retry_after > mono_now {
                    leave_wait_at = now().saturating_add(retry_after.saturating_sub(mono_now));
                } else {
                    let sig = st.group(gid)?.mls.leave(&st.session)?;
                    let leave = serde_json::to_value(Control::Leave { sig })?;
                    let saved_leaves = st.group(gid)?.rec.leaves.clone();
                    st.group_mut(gid)?.rec.leaves.retain(|(by, at, _, _)| by.0 != me || *at != joined);
                    match self.send_from_duties(&mut st, gid, &leave) {
                        Ok(_) => st.save(gid)?,
                        Err(err) if matches!(err.downcast_ref::<SendError>(), Some(SendError::EpochCap)) => {
                            let g = st.group_mut(gid)?;
                            g.rec.leaves = saved_leaves;
                            g.self_rotate = true;
                        }
                        Err(err) => {
                            st.group_mut(gid)?.rec.leaves = saved_leaves;
                            return Err(err);
                        }
                    }
                }
            }

            loop {
                let (chunk, remainder) = {
                    let g = st.group(gid)?;
                    if g.rec.lost.is_empty() {
                        break;
                    }
                    split_lost_chunk(&g.rec.lost)
                };
                if chunk.is_empty() {
                    st.group_mut(gid)?.rec.lost = remainder;
                    st.save(gid)?;
                    break;
                }
                let lost = Control::Lost { lost: chunk };
                match self.send_from_duties(&mut st, gid, &serde_json::to_value(lost)?) {
                    Ok(_) => {
                        st.group_mut(gid)?.rec.lost = remainder;
                        st.save(gid)?;
                    }
                    Err(err) if matches!(err.downcast_ref::<SendError>(), Some(SendError::EpochCap)) => {
                        st.group_mut(gid)?.self_rotate = true;
                        break;
                    }
                    Err(err) => return Err(err),
                }
            }
            let now_local = now();
            let invite_sk_expire = st
                .invite_sks
                .iter()
                .filter(|((g_id, _), sk)| g_id.as_slice() == gid && !sk.is_expired(now_local))
                .map(|(_, sk)| sk.expiry_local_ms())
                .min()
                .unwrap_or(u64::MAX);
            let g = st.group(gid)?;
            let next_at = if g.rec.stirred { next(g, st.me()) } else { u64::MAX }
                .min(invite_sk_expire)
                .min(leave_wait_at);
            let pending = due(&st, g)?;
            let commit_kind = pending.map(|change| {
                let removing = !change.remove.is_empty();
                let carrier_update = !change.carrier.is_empty() && change.carrier != g.mls.carrier();
                (removing, carrier_update)
            });
            if commit_kind.is_none() {
                st.expire(gid)?;
            }
            (commit_kind, next_at)
        };
        self.time(gid, next_at);
        let Some((removing, carrier_update)) = commit_kind else {
            return Ok(());
        };
        let fast = removing || carrier_update;
        // Before a scheduled update commit (not a removal or carrier change, and only after initial startup `/heads`
        // verification so a restarted node never pulls a tag before learning about pending removal `final_seqs`),
        // run 1 optional retained-epoch pull bounded by `UPDATE_PULL_TIMEOUT` total (without tripping the URL breaker).
        if !fast && self.read_state().groups.get(gid).is_some_and(|g| g.initial_head_checked) {
            let _ = tokio::time::timeout(
                UPDATE_PULL_TIMEOUT,
                self.carrier.pull_current(self, gid, lmk_carrier::PULL_TIMEOUT),
            )
            .await;
        }
        self.commit(gid, due).await?;
        {
            let mut st = self.lock();
            if st.groups.get(gid).is_some_and(|g| g.mls.active() && !g.evict.is_waiting()) && st.at_head(gid) {
                st.expire(gid)?;
            }
        }
        Ok(())
    }

    /// Commits this session's update at once, as a joiner does to merge its leaf into the tree.
    pub(crate) async fn merge(self: &Arc<Self>, gid: &[u8]) -> Result<()> {
        self.commit(gid, due).await.map(drop)
    }

    /// Runs the group's duties again at `at`, unless a run is timed sooner.
    pub(crate) fn time(self: &Arc<Self>, gid: &[u8], at: u64) {
        let wait = at.saturating_sub(now());
        if wait == 0 || at == u64::MAX {
            return;
        }
        {
            let mut timers = self.timers.lock().unwrap();
            if timers.get(gid).is_some_and(|due| *due <= at) {
                return;
            }
            timers.insert(gid.to_vec(), at);
        }
        let (inner, gid) = (self.clone(), gid.to_vec());
        self.spawn(async move {
            sleep(Duration::from_millis(wait)).await;
            {
                let mut timers = inner.timers.lock().unwrap();
                if timers.get(&gid) == Some(&at) {
                    timers.remove(&gid);
                }
            }
            inner.work.send(Work::Duties(gid)).ok();
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;
    use crate::Event;
    use crate::held::{CONTROL_EPOCH_HEADROOM_SEQS, MAX_AUTHOR_EPOCH_MSGS};
    use crate::test_support::{TestNet, eventually, msg, shutdown_all, stop_node_tasks, wait_event};
    use lmk_proto::clock::heard;
    use lmk_proto::membership::STALE;
    use lmk_proto::peer::Seqs;
    use lmk_proto::ranges::Ranges;

    fn seqs(key: &[u8], joined: u64, seqs: &[u64]) -> Seqs {
        Seqs { key: Bytes(key.to_vec()), joined, seqs: seqs.iter().copied().collect::<Ranges>() }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn expiry_skips_pending_outbox_records_and_starts_at_first_still_held() {
        let net = TestNet::new();
        let (alice, bob) = (net.start_mem(9).await.0, net.start_mem(9).await.0);
        let gid = net.join_pair(&alice, &bob).await;
        let old = bob.send(&gid.0, &msg("old"), None).await.unwrap();
        let recent = bob.send(&gid.0, &msg("recent"), None).await.unwrap();
        eventually("recent delivered", Duration::from_secs(30), || alice.message(&gid.0, &recent.0).unwrap().is_some()).await;

        // Pause carrier tasks on Alice and send `own` so its `outbox_meta` stays present in SQLite.
        alice.inner.carrier.shutdown_and_wait().await;
        let own = alice.send(&gid.0, &msg("pending-outbox"), None).await.unwrap();

        {
            let mut st = alice.inner.lock();
            let own_rec = st.record(&gid.0, &own.0).unwrap().unwrap();
            let own_index = own_rec.delivered.as_ref().unwrap().index;
            let recent_index = st.message(&gid.0, &recent.0).unwrap().unwrap().index;
            for message in st.messages(&gid.0).unwrap() {
                let mut record = st.record(&gid.0, &message.id.0).unwrap().unwrap();
                if message.id != recent {
                    record.delivered.as_mut().unwrap().at = now() - days(8);
                }
                st.store(&gid.0, &record).unwrap();
            }
            // `old` expires, `recent` is within carry, and `own` is SKIPPED because `outbox_meta` still exists!
            st.expire(&gid.0).unwrap();
            assert!(st.record(&gid.0, &old.0).unwrap().is_none() && st.record(&gid.0, &recent.0).unwrap().is_some() && st.record(&gid.0, &own.0).unwrap().is_some());
            assert_eq!(st.group(&gid.0).unwrap().rec.first, recent_index.min(own_index));

            // Once `outbox_meta` is retired, `own` expires too.
            st.provider.delete(&outbox_meta_key(&gid.0, own_rec.header.epoch, own_rec.header.seq)).unwrap();
            let mut rec = st.record(&gid.0, &recent.0).unwrap().unwrap();
            rec.delivered.as_mut().unwrap().at = now() - days(8);
            st.store(&gid.0, &rec).unwrap();
            st.expire(&gid.0).unwrap();
            assert!(st.messages(&gid.0).unwrap().is_empty());
            assert_eq!(st.group(&gid.0).unwrap().rec.first, own_index + 1);
        }
        shutdown_all([alice, bob]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_pass_is_timed_again_after_retry() {
        let net = TestNet::new();
        let (alice, mut events) = net.start_mem(9).await;
        for task in alice.inner.tasks.lock().unwrap().drain(..) { task.abort(); }
        let gid = alice.create(net.settings()).unwrap();
        {
            let mut st = alice.inner.lock();
            let g = st.group_mut(&gid.0).unwrap();
            (g.rec.stirred, g.rec.updated) = (true, 0);
        }
        alice.inner.merge(&gid.0).await.unwrap();
        while events.try_recv().is_ok() {}
        alice.inner.timers.lock().unwrap().clear();
        {
            let mut st = alice.inner.lock();
            let g = st.group_mut(&gid.0).unwrap();
            while g.sending.take(0, 1.0, u64::MAX) {}
            g.rec.lost = vec![seqs(b"other", 0, &[1])];
            st.save(&gid.0).unwrap();
        }
        alice.inner.duties(&gid.0);
        let warn = tokio::time::timeout(Duration::from_secs(5), events.recv()).await.unwrap().unwrap();
        assert!(matches!(&warn, Event::Warning { group: Some(group), text } if *group == gid && text.starts_with("rate:")), "{warn:?}");
        let due = alice.inner.timers.lock().unwrap().get(&gid.0).copied();
        assert!(due.is_some_and(|due| due.abs_diff(now() + RETRY) < 5_000), "{due:?}");
        eventually("passing finishes", Duration::from_secs(2), || !alice.inner.passing.lock().unwrap().contains_key(&gid.0)).await;
        alice.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_pass_for_a_log_turning_stale_is_timed_by_the_sessions_own_clock() {
        let net = TestNet::new();
        let alice = net.start_mem(9).await.0;
        for task in alice.inner.tasks.lock().unwrap().drain(..) { task.abort(); }
        let gid = alice.create(net.settings()).unwrap();
        heard(now(), now(), now() - days(1));
        alice.inner.pass(&gid.0).await.unwrap();
        let stale = {
            let st = alice.inner.lock();
            let log = st.log(&st.group(&gid.0).unwrap().rec.log.0).unwrap();
            log.at.max(log.since) + STALE
        };
        let due = alice.inner.timers.lock().unwrap().get(&gid.0).copied();
        assert!(due.is_some_and(|due| due.abs_diff(stale + days(1)) < 5_000), "{due:?}, stale at {stale}");
        let t = now();
        heard(t, t, t);
        alice.shutdown().await.unwrap();
    }

    #[test]
    fn t_grows_with_the_group_from_24_members_up_to_three_times() {
        let day = 24 * 3600;
        assert_eq!(interval(day, 3), interval(day, 24));
        assert_eq!(interval(day, 48), 2 * interval(day, 24));
        assert_eq!(interval(day, 1000), 3 * interval(day, 24));
    }

    #[test]
    fn each_member_updates_every_t_at_an_offset_of_its_own() {
        let day = 24 * 3600 * 1000;
        let (a, b) = (next_update(0, day, b"a"), next_update(0, day, b"b"));
        assert!(a != b && a <= day && b <= day);
        for updated in [1, a - 1, a, a + 1, a + 5 * 3600 * 1000] {
            let next = next_update(updated, day, b"a");
            assert!(next > updated && next <= updated + day && next % day == a % day, "{updated}: {next}");
        }
    }

    /// `expire()` compares service-clock `rule.expires` against `corrected() - carry`, not local `now() - carry`.
    #[tokio::test(flavor = "multi_thread")]
    async fn f48_expire_uses_corrected_clock_for_service_clock_rules() {
        let net = TestNet::new();
        let alice = net.start_mem(1).await.0;
        for task in alice.inner.tasks.lock().unwrap().drain(..) { task.abort(); }
        let gid = alice.create(net.settings()).unwrap();
        let local_now = now();
        heard(local_now, local_now, local_now - days(2));
        let rule_exp = corrected().saturating_sub(days(6));
        {
            let mut st = alice.inner.lock();
            let me = Bytes(st.me().to_vec());
            st.group_mut(&gid.0).unwrap().rec.invites.push(crate::Rule {
                hash: Bytes(vec![0x42; 32]), expires: rule_exp, by: me, joined: 0, to: None,
            });
            st.expire(&gid.0).unwrap();
            assert!(st.group(&gid.0).unwrap().rec.invites.iter().any(|r| r.hash.0 == vec![0x42; 32]));
        }
        let t = now();
        heard(t, t, t);
        alice.shutdown().await.unwrap();
    }

    /// Exhausting full epoch + control headroom rotates `e -> e+1` first and sends pending Lost/Leave cleanly in `e+1`.
    #[tokio::test(flavor = "multi_thread")]
    async fn r2_astra_h12_epoch_cap_rotates_before_control() {
        let net = TestNet::new();
        let (alice, bob) = (net.start_mem(1).await.0, net.start_mem(2).await.0);
        let gid = net.join_pair(&alice, &bob).await;

        let ep_before = alice.epoch(&gid.0).unwrap();
        let max_total = u64::from(MAX_AUTHOR_EPOCH_MSGS + CONTROL_EPOCH_HEADROOM_SEQS);
        {
            let mut st = alice.inner.lock();
            let g = st.group_mut(&gid.0).unwrap();
            g.rec.own_epoch_state = (ep_before, max_total, 0, 0);
            g.rec.lost.push(Seqs { key: bob.key(), joined: 1, seqs: Ranges::range(1, 1) });
            g.rec.leaving = true;
            st.save(&gid.0).unwrap();
        }
        tokio::time::timeout(Duration::from_secs(10), alice.inner.pass(&gid.0)).await.unwrap().unwrap();
        assert_eq!(alice.epoch(&gid.0).unwrap(), ep_before + 1);
        let alice_key = alice.key();
        tokio::time::timeout(Duration::from_secs(10), async {
            while { let st = alice.inner.read_state(); let g = st.group(&gid.0).unwrap(); !g.rec.lost.is_empty() || g.left(&alice_key.0).is_none() } {
                let _ = alice.inner.pass(&gid.0).await;
                sleep(Duration::from_millis(25)).await;
            }
        }).await.expect("pending Lost and Leave must send cleanly in e+1");
        shutdown_all([alice, bob]).await;
    }

    /// Failed `EpochCap` rotation honors `RETRY` backoff instead of spinning `passing` via `Work::Duties`.
    #[tokio::test(flavor = "multi_thread")]
    async fn r3_astra_m4_opus_l8_epoch_cap_duties_honors_retry_backoff() {
        let net = TestNet::new();
        let (fail_post, post_calls) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
        let mut cfg = net.config(1);
        {
            let (fp, pc, base) = (fail_post.clone(), post_calls.clone(), net.post());
            cfg.post = Arc::new(move |url, route, body| {
                let (fp, pc, base) = (fp.clone(), pc.clone(), base.clone());
                Box::pin(async move {
                    if fp.load(Ordering::SeqCst) {
                        pc.fetch_add(1, Ordering::SeqCst);
                        anyhow::bail!("injected plane1 outage during epoch-cap rotation");
                    }
                    base(url, route, body).await
                })
            });
        }
        let (alice, mut events) = net.start_cfg(cfg).await;
        let bob = net.start_mem(2).await.0;
        let gid = net.join_pair(&alice, &bob).await;

        let bob_key = bob.key();
        bob.shutdown().await.unwrap();
        stop_node_tasks(&alice).await;
        eventually("pre-test pass done", Duration::from_secs(2), || !alice.inner.passing.lock().unwrap().contains_key(&gid.0)).await;
        while events.try_recv().is_ok() {}
        alice.inner.timers.lock().unwrap().clear();

        let ep = alice.epoch(&gid.0).unwrap();
        let max_total = u64::from(MAX_AUTHOR_EPOCH_MSGS + CONTROL_EPOCH_HEADROOM_SEQS);
        {
            let mut st = alice.inner.lock();
            let g = st.group_mut(&gid.0).unwrap();
            g.rec.own_epoch_state = (ep, max_total, 0, 0);
            g.rec.lost.push(Seqs { key: bob_key, joined: 1, seqs: Ranges::range(1, 1) });
            st.save(&gid.0).unwrap();
        }
        fail_post.store(true, Ordering::SeqCst);

        alice.inner.duties(&gid.0);
        let warn = tokio::time::timeout(Duration::from_secs(5), events.recv()).await.unwrap().unwrap();
        assert!(matches!(&warn, Event::Warning { group: Some(group), text } if *group == gid && text.contains("injected plane1 outage")), "{warn:?}");
        eventually("duties exits", Duration::from_secs(2), || !alice.inner.passing.lock().unwrap().contains_key(&gid.0)).await;

        let calls_after_exit = post_calls.load(Ordering::SeqCst);
        assert!((1..=2).contains(&calls_after_exit), "got {calls_after_exit}");
        assert!(alice.inner.timers.lock().unwrap().get(&gid.0).copied().is_some_and(|due| due.abs_diff(now() + RETRY) < 5_000));
        assert!(alice.inner.read_state().group(&gid.0).unwrap().self_rotate);
        sleep(Duration::from_millis(250)).await;
        assert_eq!(post_calls.load(Ordering::SeqCst), calls_after_exit);
        alice.shutdown().await.unwrap();
    }

    /// Outgoing `Control::Lost` is chunked at receiver limits (`MAX_CONTROL_LOST_AUTHORS`, `MAX_CONTROL_LOST_RANGES`).
    #[tokio::test(flavor = "multi_thread")]
    async fn r3_astra_m5_outgoing_control_lost_chunked_at_receiver_limits() {
        let mut isolated_513 = Ranges::default();
        for i in 0..513u64 { isolated_513 = isolated_513.union(&Ranges::range(1 + i * 2, 1 + i * 2)); }
        assert_eq!(isolated_513.ranges().len(), 513);
        let (c1, r1) = split_lost_chunk(&[Seqs { key: Bytes(vec![1]), joined: 1, seqs: isolated_513.clone() }]);
        assert_eq!((c1.len(), c1[0].seqs.ranges().len(), r1.len(), r1[0].seqs.ranges().len()), (1, MAX_CONTROL_LOST_RANGES, 1, 1));
        let (c2, r2) = split_lost_chunk(&r1);
        assert_eq!((c2.len(), c2[0].seqs.ranges().len(), r2.is_empty()), (1, 1, true));

        let many_authors: Vec<Seqs> = (0..(MAX_CONTROL_LOST_AUTHORS + 1))
            .map(|i| Seqs { key: Bytes((i as u32).to_be_bytes().to_vec()), joined: 1, seqs: Ranges::range(1, 1) })
            .collect();
        let (ac1, ar1) = split_lost_chunk(&many_authors);
        assert_eq!((ac1.len(), ar1.len()), (MAX_CONTROL_LOST_AUTHORS, 1));

        let net = TestNet::new();
        let (alice, mut alice_events) = net.start_mem(1).await;
        let bob = net.start_mem(2).await.0;
        let gid = net.join_pair(&alice, &bob).await;
        while alice_events.try_recv().is_ok() {}

        let alice_key = alice.key();
        let alice_joined = bob.inner.read_state().group(&gid.0).unwrap().mls.joined(&alice_key.0).unwrap();
        {
            let mut st = alice.inner.lock();
            let a = st.group_mut(&gid.0).unwrap().author_mut(&alice_key.0, alice_joined).unwrap();
            a.held = Ranges::range(1, 1025);
            a.delivered = Ranges::range(1, 1025);
            st.save(&gid.0).unwrap();
        }
        {
            let mut st = bob.inner.lock();
            st.group_mut(&gid.0).unwrap().rec.lost = vec![Seqs { key: alice_key.clone(), joined: alice_joined, seqs: isolated_513.clone() }];
            st.save(&gid.0).unwrap();
        }
        bob.inner.pass(&gid.0).await.unwrap();
        assert!(bob.inner.read_state().group(&gid.0).unwrap().rec.lost.is_empty());

        let (mut received, mut chunks_seen) = (Ranges::default(), 0usize);
        wait_event(&mut alice_events, Duration::from_secs(10), |ev| {
            if let Event::Lost(lost) = ev && lost.group == gid {
                chunks_seen += 1;
                for entry in lost.messages {
                    assert_eq!(entry.from.key, alice_key);
                    assert!(entry.seqs.ranges().len() <= MAX_CONTROL_LOST_RANGES);
                    received = received.union(&entry.seqs);
                }
            }
            (received == isolated_513).then_some(())
        }).await;
        assert_eq!(chunks_seen, 2);
        shutdown_all([alice, bob]).await;
    }
}
