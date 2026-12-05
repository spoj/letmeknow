//! A group's duties, each derived from committed records and idempotent: a pass runs at the log's head after each
//! advance, at start, at this session's next update, and one that failed again after `RETRY`. It drops what the group
//! kept past H (preserving records that still have a pending `outbox_meta` row, and scrubbing expired invite secret
//! keys and pending admissions), recovers ordinary `Control::Leave` if failed closed or aged past `PAST_EPOCHS = 1`,
//! transfers terminal subgroup leaves atomically into durable `node/terminal_outbox/*`, runs 1 bounded `PullCurrent`
//! (`<= 5 s`) before scheduled update commits, and commits at most once with every Remove due and this session's
//! update (including subgroup/directory carrier adoption and sender self-rotation at `1_500` msgs / `48 MiB`).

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

use crate::admission::{
    AdmissionDisposition, AdmittingKey, PendingAdmission, admitting_prefix, parse_admitting_key,
};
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
    /// Drops what the group kept past H: delivered messages (skipping any own record whose `outbox_meta` row is still
    /// pending!), commit entries, invites, expired `node/invite_sk/*` and `node/admitting/*` records, earlier logs,
    /// and ended memberships.
    pub(crate) fn expire(&mut self, gid: &[u8]) -> Result<()> {
        let now_local = now();
        let now_corrected = corrected();
        let now_corrected_opt = lmk_proto::clock::correct_if_synced(now_local);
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
            .filter(|((g, _), sk)| g == gid && sk.is_expired(now_local, now_corrected_opt))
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

        // Scrub `node/admitting/<gid>/*` entries via `admission_disposition`, never while a commit is
        // posted, the group has not yet advanced past `pending.epoch`, or an upload is in flight.
        let adm_prefix = admitting_prefix(gid);
        for (raw_key, val) in self.provider.list_prefix(&adm_prefix)? {
            if let Ok(pending) = serde_json::from_slice::<PendingAdmission>(&val)
                && let Some((row_gid, row_epoch)) = parse_admitting_key(&raw_key)
            {
                let key = AdmittingKey { gid: row_gid, epoch: row_epoch };
                if matches!(
                    self.admission_disposition(&key, &pending, now_local, now_corrected_opt)?,
                    AdmissionDisposition::Drop
                ) {
                    self.drop_admission(&key)?;
                }
            }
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

/// Members of a subgroup (other than this session) that are no longer in its parent group, by leaf index.
/// Defers (returns empty) while an active parent has not yet reached a verified log head.
fn subgroup_departed(st: &State, g: &G) -> Vec<u32> {
    let Some(sub) = g.mls.settings().subgroup else { return Vec::new() };
    let Some(parent) = st.parent_ready(&sub.parent.0) else { return Vec::new() };
    let parent_keys: Vec<Vec<u8>> = parent.mls.members().into_iter().map(|m| m.key).collect();
    let me = st.me();
    g.mls.members().into_iter().filter(|m| m.key != me && !parent_keys.contains(&m.key)).map(|m| m.index).collect()
}

/// What a pass commits on the group as it stands, if anything: the Removes due (gating remote `Control::Leave`
/// removals on `seq == 0 || author.delivered.contains(seq)`), and this session's update (including leaf updates,
/// periodic T updates, subgroup/directory carrier adoption, and sender self-rotation at `1_500` msgs / `48 MiB`).
fn due(st: &State, g: &G) -> Result<Option<Change>> {
    let gid = g.mls.id();
    let me = st.me();
    let admin = g.mls.admin(me);
    let mut change = Change::default();
    if admin {
        for index in subgroup_departed(st, g) {
            if !change.remove.contains(&index) {
                change.remove.push(index);
            }
        }
    }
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

/// Splits the leading valid `Control::Lost` chunk off `pending`, enforcing both receiver limits
/// (`MAX_CONTROL_LOST_AUTHORS = 256` entries per control and `MAX_CONTROL_LOST_RANGES = 512` ranges per entry,
/// Astra M5). Returns `(chunk_to_send, remaining_pending)` so callers retire ONLY queued portions.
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
            if let Some(sub) = g.mls.settings().subgroup {
                let local_exit = match st.groups.get(&sub.parent.0) {
                    None => true,
                    Some(p) if !p.mls.active() => true,
                    Some(_) => match st.parent_ready(&sub.parent.0) {
                        // Parent is active locally but not yet verified at head: defer exit & removals.
                        None => false,
                        Some(_) => {
                            let departed = subgroup_departed(&st, g);
                            let members_len = g.mls.members().len();
                            !departed.is_empty() && members_len.saturating_sub(departed.len()) <= 1
                        }
                    },
                };
                if local_exit {
                    self.terminal_exit(&mut st, gid)?;
                    return Ok(());
                }
            }
            // Ordinary `Control::Leave` recovery: if `rec.leaving` and our previous Leave failed closed or aged past
            // `PAST_EPOCHS = 1`, clear the stale `leaves` entry and re-send a fresh `Control::Leave` in `current_epoch`.
            let me = st.me().to_vec();
            let resend_leave = {
                let g = st.group(gid)?;
                if g.rec.leaving && g.mls.members().len() > 1 {
                    let cur_ep = g.mls.epoch();
                    match (g.mls.joined(&me), g.left(&me)) {
                        (Some(joined), Some((seq, _))) => match st.record_at(gid, &me, joined, seq)? {
                            Some(rec) if !rec.send_failed && rec.header.epoch.saturating_add(1) >= cur_ep => None,
                            _ => Some(joined),
                        },
                        (Some(joined), None) => Some(joined),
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
            let mut sole_expire = u64::MAX;
            let g = st.group(gid)?;
            if g.mls.settings().subgroup.is_some() && g.mls.members().len() == 1 {
                let mut last_active = g.rec.created.max(g.rec.updated);
                if g.rec.index >= g.rec.first.max(1)
                    && let Ok(Some(id)) = get::<Bytes>(&st.provider, &delivered_key(gid, g.rec.index))
                    && let Ok(Some(record)) = st.record(gid, &id.0)
                    && let Some(delivered) = record.delivered
                {
                    last_active = last_active.max(delivered.at);
                }
                let at = last_active.saturating_add(days(g.mls.settings().carry));
                if last_active > 0 && now() >= at {
                    self.gone(&mut st, gid, None);
                    return Ok(());
                }
                sole_expire = at;
            }
            let now_local = now();
            let now_corr = lmk_proto::clock::correct_if_synced(now_local);
            let invite_sk_expire = st
                .invite_sks
                .iter()
                .filter(|((g_id, _), sk)| g_id.as_slice() == gid && !sk.is_expired(now_local, now_corr))
                .map(|(_, sk)| sk.next_expiry_local(now_local, now_corr))
                .min()
                .unwrap_or(u64::MAX);
            let g = st.group(gid)?;
            let next_at = if g.rec.stirred { next(g, st.me()) } else { u64::MAX }
                .min(sole_expire)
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
        let _fast = fast.then(|| self.begin_fast_commit(gid));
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
    use super::*;
    use crate::test_support::TestNet;
    use lmk_proto::peer::Seqs;
    use lmk_proto::ranges::Ranges;

    fn seqs(key: &[u8], joined: u64, seqs: &[u64]) -> Seqs {
        Seqs { key: Bytes(key.to_vec()), joined, seqs: seqs.iter().copied().collect::<Ranges>() }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn expiry_skips_pending_outbox_records_and_starts_at_first_still_held() {
        use crate::{INVITE_VALID, Node};
        use lmk_core::provider::SqliteProvider;
        use serde_json::json;

        let net = TestNet::new();
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(9)).await.unwrap().0;
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(9)).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();
        bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        let old = bob.send(&gid.0, &json!({ "type": "message", "content": "old" }), None).await.unwrap();
        let recent = bob.send(&gid.0, &json!({ "type": "message", "content": "recent" }), None).await.unwrap();
        tokio::time::timeout(Duration::from_secs(30), async {
            while alice.message(&gid.0, &recent.0).unwrap().is_none() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        // Pause carrier tasks on Alice and send `own` so its `outbox_meta` stays present in SQLite.
        alice.inner.carrier.shutdown_and_wait().await;
        let own = alice.send(&gid.0, &json!({ "type": "message", "content": "pending-outbox" }), None).await.unwrap();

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
            assert!(st.record(&gid.0, &old.0).unwrap().is_none(), "expired peer record must be dropped");
            assert!(st.record(&gid.0, &recent.0).unwrap().is_some(), "recent record must survive");
            assert!(st.record(&gid.0, &own.0).unwrap().is_some(), "pending outbox record must survive expire()");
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
        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_pass_is_timed_again_after_retry() {
        use crate::{Event, Node};
        use lmk_core::provider::SqliteProvider;

        let net = TestNet::new();
        let (alice, mut events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(9)).await.unwrap();
        for task in alice.inner.tasks.lock().unwrap().drain(..) {
            task.abort();
        }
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
        while alice.inner.passing.lock().unwrap().contains_key(&gid.0) {
            sleep(Duration::from_millis(1)).await;
        }
        alice.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_pass_for_a_log_turning_stale_is_timed_by_the_sessions_own_clock() {
        use crate::Node;
        use lmk_core::provider::SqliteProvider;
        use lmk_proto::clock::heard;
        use lmk_proto::membership::STALE;

        let net = TestNet::new();
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(9)).await.unwrap().0;
        for task in alice.inner.tasks.lock().unwrap().drain(..) {
            task.abort();
        }
        let gid = alice.create(net.settings()).unwrap();
        heard(now(), now(), now() - days(1));
        alice.inner.pass(&gid.0).await.unwrap();
        let stale = {
            let st = alice.inner.lock();
            let log = st.log(&st.group(&gid.0).unwrap().rec.log.0).unwrap();
            log.at.max(log.since) + STALE
        };
        let due = alice.inner.timers.lock().unwrap().get(&gid.0).copied();
        assert!(due.is_some_and(|due| due.abs_diff(stale + days(1)) < 5_000), "{due:?}, stale at {stale} by the service's clock");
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
            assert!(next > updated && next <= updated + day, "{updated}: {next}");
            assert_eq!(next % day, a % day, "on the member's slot");
        }
    }

    /// F48: `expire()` compares service-clock `rule.expires` against `corrected() - carry`, not local `now() - carry`.
    #[tokio::test(flavor = "multi_thread")]
    async fn f48_expire_uses_corrected_clock_for_service_clock_rules() {
        use crate::Node;
        use lmk_core::provider::SqliteProvider;
        use lmk_proto::clock::heard;

        let net = TestNet::new();
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
        for task in alice.inner.tasks.lock().unwrap().drain(..) {
            task.abort();
        }
        let gid = alice.create(net.settings()).unwrap();
        let local_now = now();
        heard(local_now, local_now, local_now - days(2));
        let rule_exp = corrected().saturating_sub(days(6));
        {
            let mut st = alice.inner.lock();
            let me = Bytes(st.me().to_vec());
            st.group_mut(&gid.0).unwrap().rec.invites.push(crate::Rule {
                hash: Bytes(vec![0x42; 32]),
                expires: rule_exp,
                by: me,
                joined: 0,
                to: None,
            });
            st.expire(&gid.0).unwrap();
            assert!(
                st.group(&gid.0).unwrap().rec.invites.iter().any(|r| r.hash.0 == vec![0x42; 32]),
                "rule within carry by service clock must not expire early when local clock is ahead"
            );
        }
        let t = now();
        heard(t, t, t);
        alice.shutdown().await.unwrap();
    }

    /// Gate 7 + Neon M4: Subgroup `local_exit` rolls back cleanly on genuine SQLite errors without forgetting the
    /// subgroup, and once storage recovers succeeds even when the local `g.sending` burst bucket is completely empty!
    #[tokio::test(flavor = "multi_thread")]
    async fn path_b_gate7_terminal_leave_does_not_forget_on_send_error() {
        use crate::{INVITE_VALID, Node};
        use lmk_core::provider::SqliteProvider;
        use lmk_proto::group::{Settings, Subgroup};

        let dir = tempfile::tempdir().unwrap();
        let alice_db = dir.path().join("alice.db");
        let net = TestNet::new();
        let alice = Node::start(SqliteProvider::open(&alice_db).unwrap(), net.config(1)).await.unwrap().0;
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;

        let parent_gid = alice.create(net.settings()).unwrap();
        bob.join(&alice.invite(&parent_gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.caught_up(&parent_gid.0).await.unwrap();
        bob.caught_up(&parent_gid.0).await.unwrap();

        let mut members = vec![alice.key(), bob.key()];
        members.sort();
        let sub_settings = Settings {
            carrier: None,
            subgroup: Some(Subgroup { parent: parent_gid.clone(), members }),
            ..net.settings()
        };
        let sub_gid = alice.create(sub_settings).unwrap();
        let sub_inv = tokio::time::timeout(Duration::from_secs(5), alice.invite(&sub_gid.0, INVITE_VALID, None))
            .await
            .expect("subgroup invite")
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), bob.join(&sub_inv, None))
            .await
            .expect("bob subgroup join")
            .unwrap();
        alice.caught_up(&sub_gid.0).await.unwrap();
        bob.caught_up(&sub_gid.0).await.unwrap();

        // Inject a SQLite failure on terminal_outbox writes so `terminal_exit` fails mid-savepoint.
        let trigger_conn = rusqlite::Connection::open(&alice_db).unwrap();
        trigger_conn
            .execute_batch(
                "CREATE TRIGGER fail_terminal_outbox_write
                 BEFORE INSERT ON lmk
                 WHEN hex(substr(NEW.key, 1, 21)) = '6E6F64652F7465726D696E616C5F6F7574626F782F'
                 BEGIN
                     SELECT RAISE(ABORT, 'injected terminal outbox failure');
                 END;",
            )
            .unwrap();

        {
            let mut st = alice.inner.lock();
            alice.inner.forget(&mut st, &parent_gid.0).unwrap();
        }

        let err = alice.inner.pass(&sub_gid.0).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("injected terminal outbox failure"),
            "expected injected terminal outbox failure, got {err:#}"
        );
        assert!(alice.groups().contains(&sub_gid), "subgroup must NOT be forgotten when terminal Leave fails");

        // Drop the trigger AND drain `g.sending` completely — Neon M4 requires terminal Leave to bypass the local
        // outbound chat burst bucket so exit always succeeds!
        trigger_conn.execute_batch("DROP TRIGGER fail_terminal_outbox_write;").unwrap();
        drop(trigger_conn);
        {
            let mut st = alice.inner.lock();
            let g = st.group_mut(&sub_gid.0).unwrap();
            while g.sending.take(0, 1.0, u64::MAX) {}
        }
        alice.inner.pass(&sub_gid.0).await.unwrap();
        assert!(!alice.groups().contains(&sub_gid), "subgroup must be forgotten even with drained sending bucket");

        tokio::time::timeout(Duration::from_secs(10), async {
            while !bob.left(&sub_gid.0, &alice.key().0).unwrap_or(false)
                && bob.members(&sub_gid.0).unwrap().iter().any(|m| m.key == alice.key())
            {
                sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("Bob must receive Alice's terminal Leave");

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }

    /// Round 2 Astra H12 + Neon M4:
    /// - Part A: When full epoch + control headroom cap (`MAX_AUTHOR_EPOCH_MSGS + CONTROL_EPOCH_HEADROOM_SEQS`) is
    ///   exhausted AND `g.rec.lost` / `g.rec.leaving` are pending, `duties::pass()` does NOT wedge on `EpochCap`; it
    ///   commits an epoch rotation FIRST (`e -> e+1`) and sends the pending controls cleanly in `e+1`!
    /// - Part B: Subgroup `terminal_exit` at full control headroom cap ALSO completes local exit cleanly without wedging!
    #[tokio::test(flavor = "multi_thread")]
    async fn r2_astra_h12_neon_m4_epoch_cap_rotates_before_control_and_terminal_exit_succeeds() {
        use crate::held::{CONTROL_EPOCH_HEADROOM_SEQS, MAX_AUTHOR_EPOCH_MSGS};
        use crate::{INVITE_VALID, Node, Seqs};
        use lmk_core::provider::SqliteProvider;
        use lmk_proto::group::{Settings, Subgroup};
        use lmk_proto::ranges::Ranges;

        let net = TestNet::new();
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;

        let gid = alice.create(net.settings()).unwrap();
        bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.caught_up(&gid.0).await.unwrap();
        bob.caught_up(&gid.0).await.unwrap();

        // Part A: Exhaust full epoch + control headroom on Alice while both `rec.lost` and `rec.leaving` are pending!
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
        // First `pass()` hits `EpochCap` on Leave/Lost, retains them, sets `self_rotate`, and commits `ep_before -> ep_before + 1`!
        tokio::time::timeout(Duration::from_secs(10), alice.inner.pass(&gid.0))
            .await
            .expect("Astra H12: pass() rotation must not hang")
            .unwrap();
        assert_eq!(alice.epoch(&gid.0).unwrap(), ep_before + 1, "Astra H12: pass() must rotate epoch first");
        // Wait for background/next `pass()` in `ep_before + 1` to send BOTH pending `Control::Lost` AND `Control::Leave`!
        let alice_key = alice.key();
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let done = {
                    let st = alice.inner.read_state();
                    let g = st.group(&gid.0).unwrap();
                    g.rec.lost.is_empty() && g.left(&alice_key.0).is_some()
                };
                if done {
                    break;
                }
                let _ = alice.inner.pass(&gid.0).await;
                sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("Astra H12: pending Lost and Leave must send cleanly in e+1 after rotation");

        // Part B: Subgroup `terminal_exit` with BOTH full control headroom cap AND empty `sending` bucket completes!
        {
            let alice2 = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(3)).await.unwrap().0;
            let bob2 = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(4)).await.unwrap().0;
            let pg = alice2.create(net.settings()).unwrap();
            bob2.join(&alice2.invite(&pg.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
            alice2.caught_up(&pg.0).await.unwrap();
            bob2.caught_up(&pg.0).await.unwrap();
            let mut m = vec![alice2.key(), bob2.key()];
            m.sort();
            let sg = alice2
                .create(Settings { carrier: None, subgroup: Some(Subgroup { parent: pg.clone(), members: m }), ..net.settings() })
                .unwrap();
            bob2.join(&alice2.invite(&sg.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
            alice2.caught_up(&sg.0).await.unwrap();
            {
                let mut st = alice2.inner.lock();
                alice2.inner.forget(&mut st, &pg.0).unwrap();
                let g = st.group_mut(&sg.0).unwrap();
                let ep = g.mls.epoch();
                g.rec.own_epoch_state = (ep, max_total, 0, 0);
                while g.sending.take(0, 1.0, u64::MAX) {}
            }
            alice2.inner.pass(&sg.0).await.unwrap();
            assert!(!alice2.groups().contains(&sg), "Astra H12 + Neon M4: subgroup terminal_exit must not wedge at epoch cap");
            alice2.shutdown().await.unwrap();
            bob2.shutdown().await.unwrap();
        }

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }

    /// Round 3 Astra M4 + Opus L8:
    /// When `duties::pass()` hits `EpochCap` on `Control::Lost` / `Control::Leave` and the subsequent rotation
    /// commit fails (e.g. Plane 1 down), `send_from_duties` must NOT re-enqueue `Work::Duties` while `pass()` is
    /// already running — otherwise `passing`'s `again` flag spins in a tight loop instead of honoring `RETRY` backoff!
    #[tokio::test(flavor = "multi_thread")]
    async fn r3_astra_m4_opus_l8_epoch_cap_duties_honors_retry_backoff() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        use crate::held::{CONTROL_EPOCH_HEADROOM_SEQS, MAX_AUTHOR_EPOCH_MSGS};
        use crate::{Event, INVITE_VALID, Node, Seqs};
        use lmk_core::provider::SqliteProvider;
        use lmk_proto::ranges::Ranges;

        let net = TestNet::new();
        let fail_post = Arc::new(AtomicBool::new(false));
        let post_calls = Arc::new(AtomicUsize::new(0));
        let inner_post = net.post();
        let mut cfg = net.config(1);
        {
            let fail_post = fail_post.clone();
            let post_calls = post_calls.clone();
            cfg.post = Arc::new(move |url, route, body| {
                let fail_post = fail_post.clone();
                let post_calls = post_calls.clone();
                let inner_post = inner_post.clone();
                Box::pin(async move {
                    if fail_post.load(Ordering::SeqCst) {
                        post_calls.fetch_add(1, Ordering::SeqCst);
                        anyhow::bail!("injected plane1 outage during epoch-cap rotation");
                    }
                    inner_post(url, route, body).await
                })
            });
        }
        let (alice, mut events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap();
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;

        let gid = alice.create(net.settings()).unwrap();
        bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.caught_up(&gid.0).await.unwrap();
        bob.caught_up(&gid.0).await.unwrap();

        // Pause background periodic tasks and carrier watchers so only our explicit `duties()` call runs.
        let bob_key = bob.key();
        bob.shutdown().await.unwrap();
        let mut bg: Vec<_> = alice.inner.tasks.lock().unwrap().drain(..).collect();
        bg.extend(alice.inner.carrier.abort_all());
        for task in &bg {
            task.abort();
        }
        for task in bg {
            let _ = task.await;
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while alice.inner.passing.lock().unwrap().contains_key(&gid.0) {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("pre-test duties pass must finish before injecting Plane 1 outage");
        while events.try_recv().is_ok() {}
        alice.inner.timers.lock().unwrap().clear();

        // Exhaust full epoch + control headroom cap and queue pending `Control::Lost`, then break Plane 1.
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
        // The failing rotation emits one warning and exits `passing` promptly instead of spinning.
        let warn = tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .expect("duties failure warning must arrive promptly")
            .unwrap();
        assert!(
            matches!(&warn, Event::Warning { group: Some(group), text } if *group == gid && text.contains("injected plane1 outage")),
            "unexpected warning: {warn:?}"
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while alice.inner.passing.lock().unwrap().contains_key(&gid.0) {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("Astra M4 + Opus L8: duties loop must exit after failure instead of spinning on EpochCap");

        let calls_after_exit = post_calls.load(Ordering::SeqCst);
        assert!(
            (1..=2).contains(&calls_after_exit),
            "expected a single failed rotation attempt (1..=2 Plane 1 posts), got {calls_after_exit}"
        );
        let due_at = alice.inner.timers.lock().unwrap().get(&gid.0).copied();
        assert!(
            due_at.is_some_and(|due| due.abs_diff(now() + RETRY) < 5_000),
            "expected RETRY backoff timer (~10m), got {due_at:?}"
        );
        assert!(
            alice.inner.read_state().group(&gid.0).unwrap().self_rotate,
            "self_rotate must remain armed for the next retry"
        );

        // Sleep 250ms and confirm no further Plane 1 posts occur (no tight spin).
        sleep(Duration::from_millis(250)).await;
        assert_eq!(
            post_calls.load(Ordering::SeqCst),
            calls_after_exit,
            "no extra Plane 1 calls must occur while backing off for RETRY"
        );

        alice.shutdown().await.unwrap();
    }

    /// Round 3 Astra M5:
    /// Outgoing `Control::Lost` MUST be split at receiver limits (`MAX_CONTROL_LOST_AUTHORS = 256` entries and
    /// `MAX_CONTROL_LOST_RANGES = 512` ranges per author), retiring ONLY queued portions so a 513-range gap list
    /// is never silently dropped by peers' `held.rs` validation.
    #[tokio::test(flavor = "multi_thread")]
    async fn r3_astra_m5_outgoing_control_lost_chunked_at_receiver_limits() {
        use crate::{Event, INVITE_VALID, Node, Seqs};
        use lmk_core::provider::SqliteProvider;
        use lmk_proto::ranges::Ranges;

        // Part A: Unit verification of `split_lost_chunk` on >512 ranges and >256 authors.
        let mut isolated_513 = Ranges::default();
        for i in 0..513u64 {
            let s = 1 + i * 2;
            isolated_513 = isolated_513.union(&Ranges::range(s, s));
        }
        assert_eq!(isolated_513.ranges().len(), 513);
        let (c1, r1) = split_lost_chunk(&[Seqs { key: Bytes(vec![1]), joined: 1, seqs: isolated_513.clone() }]);
        assert_eq!(c1.len(), 1);
        assert_eq!(c1[0].seqs.ranges().len(), MAX_CONTROL_LOST_RANGES);
        assert_eq!(r1.len(), 1);
        assert_eq!(r1[0].seqs.ranges().len(), 1);
        let (c2, r2) = split_lost_chunk(&r1);
        assert_eq!(c2.len(), 1);
        assert_eq!(c2[0].seqs.ranges().len(), 1);
        assert!(r2.is_empty());

        let many_authors: Vec<Seqs> = (0..(MAX_CONTROL_LOST_AUTHORS + 1))
            .map(|i| Seqs { key: Bytes((i as u32).to_be_bytes().to_vec()), joined: 1, seqs: Ranges::range(1, 1) })
            .collect();
        let (ac1, ar1) = split_lost_chunk(&many_authors);
        assert_eq!(ac1.len(), MAX_CONTROL_LOST_AUTHORS);
        assert_eq!(ar1.len(), 1);

        // Part B: End-to-end delivery of 513 isolated missing sequences from Bob to Alice across two `Control::Lost`
        // chunks — Alice must accept BOTH chunks and emit `Event::Lost` covering all 513 sequences.
        let net = TestNet::new();
        let (alice, mut alice_events) =
            Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap();
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;

        let gid = alice.create(net.settings()).unwrap();
        bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.caught_up(&gid.0).await.unwrap();
        bob.caught_up(&gid.0).await.unwrap();
        while alice_events.try_recv().is_ok() {}

        let alice_key = alice.key();
        let alice_joined = bob.inner.read_state().group(&gid.0).unwrap().mls.joined(&alice_key.0).unwrap();
        // Record Alice's own seq range up to 1025 so Alice's `Control::Lost` receiver accepts all 513 odd seqs
        // (1, 3, ..., 1025) within `1..=author.last()`.
        {
            let mut st = alice.inner.lock();
            let g = st.group_mut(&gid.0).unwrap();
            let a = g.author_mut(&alice_key.0, alice_joined).unwrap();
            a.held = Ranges::range(1, 1025);
            a.delivered = Ranges::range(1, 1025);
            st.save(&gid.0).unwrap();
        }
        {
            let mut st = bob.inner.lock();
            let g = st.group_mut(&gid.0).unwrap();
            g.rec.lost = vec![Seqs { key: alice_key.clone(), joined: alice_joined, seqs: isolated_513.clone() }];
            st.save(&gid.0).unwrap();
        }
        bob.inner.pass(&gid.0).await.unwrap();
        assert!(
            bob.inner.read_state().group(&gid.0).unwrap().rec.lost.is_empty(),
            "Bob must queue both chunks and clear pending rec.lost"
        );

        let mut received = Ranges::default();
        let mut chunks_seen = 0usize;
        tokio::time::timeout(Duration::from_secs(10), async {
            while received != isolated_513 {
                if let Some(ev) = alice_events.recv().await
                    && let Event::Lost(lost) = ev
                    && lost.group == gid
                {
                    chunks_seen += 1;
                    for entry in lost.messages {
                        assert_eq!(entry.from.key, alice_key);
                        assert!(
                            entry.seqs.ranges().len() <= MAX_CONTROL_LOST_RANGES,
                            "each chunk must stay within MAX_CONTROL_LOST_RANGES"
                        );
                        received = received.union(&entry.seqs);
                    }
                }
            }
        })
        .await
        .expect("Alice must receive all 513 isolated lost sequences across chunked Control::Lost messages");
        assert_eq!(chunks_seen, 2, "513 isolated ranges must be delivered in exactly 2 chunks (512 + 1)");

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }

    /// B-M2 regression: When parent P is active locally (`initial_head_checked == false` or `!at_log_head`) at a stale
    /// epoch lacking co-member Carol, `duties::pass()` on child subgroups MUST defer both `terminal_exit` (2-member DM)
    /// and admin `Remove` commits (3-member subgroup) until P catches up to a verified head. Once P catches up with
    /// Carol present, subgroups stay intact; once Carol genuinely leaves P and P reaches verified head, subgroups exit /
    /// remove Carol cleanly.
    #[tokio::test(flavor = "multi_thread")]
    async fn b_m2_subgroup_defers_exit_and_removal_while_parent_not_ready() {
        use std::collections::HashSet;
        use std::sync::Mutex;
        use crate::{Config, INVITE_VALID, Node};
        use lmk_core::provider::SqliteProvider;
        use lmk_proto::group::{Settings, Subgroup};
        use lmk_proto::membership::{Heads, Read as MemRead};

        let net = TestNet::new();
        let blocked_caps: Arc<Mutex<HashSet<[u8; 32]>>> = Arc::default();
        let mut alice_cfg: Config = net.config(1);
        {
            let base_post = net.post();
            let caps_cl = blocked_caps.clone();
            alice_cfg.post = Arc::new(move |domain, route, body| {
                let base = base_post.clone();
                let is_blocked = {
                    let caps = caps_cl.lock().unwrap();
                    if caps.is_empty() {
                        false
                    } else if route.ends_with("/read") {
                        serde_json::from_slice::<MemRead>(&body).is_ok_and(|r| caps.contains(&r.capability))
                    } else if route.ends_with("/heads") {
                        serde_json::from_slice::<Heads>(&body).is_ok_and(|h| h.logs.iter().any(|k| caps.contains(&k.0)))
                    } else {
                        false
                    }
                };
                Box::pin(async move {
                    if is_blocked {
                        anyhow::bail!("simulated transient Plane 1 error on parent log");
                    }
                    base(domain, route, body).await
                })
            });
        }
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), alice_cfg).await.unwrap().0;
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
        let carol = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(3)).await.unwrap().0;

        let alice_key = alice.key();
        let bob_key = bob.key();
        let carol_key = carol.key();

        // Bob creates parent P; Alice joins P (`{Alice, Bob}`).
        let parent_gid = bob.create(net.settings()).unwrap();
        alice.join(&bob.invite(&parent_gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        bob.caught_up(&parent_gid.0).await.unwrap();
        alice.caught_up(&parent_gid.0).await.unwrap();

        // Alice creates 3-member subgroup S3 (`[Alice, Bob, Carol]`, promotes Bob to admin) and
        // 2-member DM subgroup S2 (`[Alice, Carol]`).
        let mut m3 = vec![alice_key.clone(), bob_key.clone(), carol_key.clone()];
        m3.sort();
        let s3_gid = alice
            .create(Settings {
                carrier: None,
                subgroup: Some(Subgroup { parent: parent_gid.clone(), members: m3 }),
                ..net.settings()
            })
            .unwrap();
        bob.join(&alice.invite(&s3_gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.change_settings(&s3_gid.0, |s| s.admins.push(bob_key.clone())).await.unwrap();
        alice.caught_up(&s3_gid.0).await.unwrap();
        bob.caught_up(&s3_gid.0).await.unwrap();

        let mut m2 = vec![alice_key.clone(), carol_key.clone()];
        m2.sort();
        let s2_gid = alice
            .create(Settings {
                carrier: None,
                subgroup: Some(Subgroup { parent: parent_gid.clone(), members: m2 }),
                ..net.settings()
            })
            .unwrap();

        // Block Alice's Plane 1 ONLY for parent P's current log capability and reset P's `initial_head_checked`
        // (simulating a startup where P's `/heads` failed transiently while S2 and S3 succeeded).
        let parent_cap = {
            let mut st = alice.inner.lock();
            let log_id = {
                let g = st.group_mut(&parent_gid.0).unwrap();
                g.initial_head_checked = false;
                g.at_log_head = false;
                g.rec.log.0.clone()
            };
            st.capability(&log_id).unwrap()
        };
        blocked_caps.lock().unwrap().insert(parent_cap);

        // Bob admits Carol to parent P and S3; Alice admits Carol to S2. Alice catches up S2 and S3 (NOT P!).
        carol.join(&bob.invite(&parent_gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        carol.join(&bob.invite(&s3_gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        carol.join(&alice.invite(&s2_gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        bob.caught_up(&parent_gid.0).await.unwrap();
        bob.caught_up(&s3_gid.0).await.unwrap();
        alice.caught_up(&s3_gid.0).await.unwrap();
        alice.caught_up(&s2_gid.0).await.unwrap();

        // Alice's local P still lacks Carol and is `!initial_head_checked && !at_log_head`, while S2 = {Alice, Carol}
        // and S3 = {Alice, Bob, Carol} (Alice is admin).
        assert!(
            !alice.members(&parent_gid.0).unwrap().iter().any(|m| m.key == carol_key),
            "Alice's stale P view must not yet include Carol"
        );
        assert!(alice.members(&s2_gid.0).unwrap().iter().any(|m| m.key == carol_key));
        assert!(alice.members(&s3_gid.0).unwrap().iter().any(|m| m.key == carol_key));

        // 1. With `!initial_head_checked` on P: `pass(S2)` and `pass(S3)` MUST defer!
        alice.inner.pass(&s2_gid.0).await.unwrap();
        alice.inner.pass(&s3_gid.0).await.unwrap();
        assert!(alice.groups().contains(&s2_gid), "B-M2: S2 must NOT terminal_exit while P !initial_head_checked");
        assert!(
            alice.members(&s3_gid.0).unwrap().iter().any(|m| m.key == carol_key),
            "B-M2: S3 admin must NOT remove Carol while P !initial_head_checked"
        );

        // 2. Even with `initial_head_checked = true` and `at_log_head = false` on P: `pass(S2)` and `pass(S3)` MUST defer!
        {
            let mut st = alice.inner.lock();
            st.group_mut(&parent_gid.0).unwrap().initial_head_checked = true;
        }
        alice.inner.pass(&s2_gid.0).await.unwrap();
        alice.inner.pass(&s3_gid.0).await.unwrap();
        assert!(alice.groups().contains(&s2_gid), "B-M2: S2 must NOT terminal_exit while P !at_log_head");
        assert!(
            alice.members(&s3_gid.0).unwrap().iter().any(|m| m.key == carol_key),
            "B-M2: S3 admin must NOT remove Carol while P !at_log_head"
        );

        // 3. Unblock P and let P catch up (`on_initial_head_checked` wakes S2 and S3): Carol is now in P, so both stay intact!
        blocked_caps.lock().unwrap().clear();
        alice.caught_up(&parent_gid.0).await.unwrap();
        assert!(alice.members(&parent_gid.0).unwrap().iter().any(|m| m.key == carol_key));
        alice.inner.pass(&s2_gid.0).await.unwrap();
        alice.inner.pass(&s3_gid.0).await.unwrap();
        assert!(alice.groups().contains(&s2_gid), "S2 must stay active once P catches up with Carol");
        assert!(
            alice.members(&s3_gid.0).unwrap().iter().any(|m| m.key == carol_key),
            "S3 must keep Carol once P catches up with Carol"
        );

        // 4. Genuine departure: shut down Carol first so Carol cannot race ahead with an asynchronous
        // `Control::Leave` on S2 (which would turn Alice's S2 into a 1-member `sole_expire` subgroup before
        // Alice catches up P), then Bob removes Carol from P -> Alice catches up P -> S2 exits via `local_exit`
        // and S3 removes Carol via `subgroup_departed`!
        carol.shutdown().await.unwrap();
        assert!(bob.remove(&parent_gid.0, std::slice::from_ref(&carol_key)).await.unwrap());
        alice.caught_up(&parent_gid.0).await.unwrap();
        assert!(
            alice.inner.read_state().parent_ready(&parent_gid.0).is_some(),
            "parent P must be ready at head after alice.caught_up(P)"
        );
        if tokio::time::timeout(Duration::from_secs(30), async {
            while alice.groups().contains(&s2_gid)
                || alice.members(&s3_gid.0).unwrap().iter().any(|m| m.key == carol_key)
            {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .is_err()
        {
            let st = alice.inner.read_state();
            let s2_present = st.groups.contains_key(&s2_gid.0);
            let s2_members = st.groups.get(&s2_gid.0).map(|g| g.mls.members().len());
            let s3_has_carol = st.groups.get(&s3_gid.0).is_some_and(|g| g.mls.members().iter().any(|m| m.key == carol_key.0));
            let p_ready = st.parent_ready(&parent_gid.0).is_some();
            let p_at_log_head = st.groups.get(&parent_gid.0).map(|g| (g.initial_head_checked, g.at_log_head));
            panic!(
                "S2 must terminal_exit and S3 must remove Carol once Carol genuinely leaves ready parent P \
                 (s2_present={s2_present}, s2_members={s2_members:?}, s3_has_carol={s3_has_carol}, \
                 p_ready={p_ready}, p_head={p_at_log_head:?})"
            );
        }

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }
}
