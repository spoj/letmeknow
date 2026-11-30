//! A group's duties, each derived from committed records and idempotent: a pass runs at the log's head after each
//! advance, at start, at this session's next update, and one that failed again after `RETRY`. It drops what the group
//! kept past H (and scrubs expired invite secret keys and pending admissions), runs 1 bounded `PullCurrent` (`<= 5 s`)
//! before scheduled update commits, and commits at most once with every Remove due and this session's update if due.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use lmk_core::group::{self as core, Change, MAX_CUT_STEP};
use lmk_proto::Bytes;
use lmk_proto::clock::corrected;
use lmk_proto::group::Control;
use lmk_proto::held::Cut;
use sha2::{Digest, Sha256};
use tokio::time::sleep;

use crate::admission::{AdmittingKey, PendingAdmission, admitting_prefix, parse_admitting_key};
use crate::carrier::{CarrierOp, invite_sk_key};
use crate::held::delivered_key;
use crate::logs::LAPSE_WAIT;
use crate::reading::commit_key;
use crate::sending::UploadMode;
use crate::{G, Inner, State, Work, days, get, hex, now};

/// How soon a pass runs again after it failed, as while the service is down.
const RETRY: u64 = 10 * 60 * 1000;
/// Bounded current-epoch dropbox pull before a scheduled update commit (`5 s`).
const UPDATE_PULL_TIMEOUT: Duration = Duration::from_secs(5);
/// How long after this session last showed itself, by a commit or message of its own, it sends a `present`, once the
/// group moved past the epoch it showed itself in.
pub(crate) const PRESENT: u64 = 2 * 24 * 3600 * 1000;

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
    /// The cut a commit removing `removing` carries: per member of the epoch, walks contiguously from the current cut
    /// through records whose `prev` chains and that EVERY staying active entitled member holds under R1 (any-epoch
    /// cumulative `Summary.held`), advancing the cut endpoint to the highest walked record sealed in the current epoch
    /// so core always receives a current-epoch signed endpoint (`new.sealed == epoch`).
    pub(crate) fn cut_for(&self, gid: &[u8], removing: &[u32]) -> Result<Vec<Cut>> {
        let g = self.group(gid)?;
        let epoch = g.mls.epoch();
        let mut cut = Vec::new();
        for r in g.mls.cut() {
            let mut kept = r.clone();
            let mut walk_seq = r.seq;
            let mut walk_id = r.id.clone();
            while walk_seq < r.seq + MAX_CUT_STEP {
                let Some(record) = self.record_at(gid, &r.key.0, r.joined, walk_seq + 1)? else { break };
                let chained = record.header.prev.as_ref().map(|(id, _)| id) == (walk_seq > 0).then_some(&walk_id);
                if !chained || !self.all_active_entitled_hold(gid, &r.key.0, r.joined, &record, removing)? {
                    break;
                }
                walk_seq += 1;
                walk_id = record.id;
                if let Some((_, sealing)) = record.sealing.as_ref().filter(|(sealed, _)| *sealed == epoch) {
                    kept = core::claim(gid, &sealing.0)?;
                }
            }
            cut.push(kept);
        }
        Ok(cut)
    }

    /// Drops what the group kept past H: delivered messages (but this session's own that no cut kept), commit entries,
    /// invites, expired `node/invite_sk/*` and `node/admitting/*` records, earlier logs, and ended memberships.
    /// Rule 3: NEVER sets `g.summary_dirty`.
    fn expire(&mut self, gid: &[u8]) -> Result<()> {
        let now_corrected = corrected();
        let carry_ms = days(self.group(gid)?.mls.settings().carry);
        let before = now().saturating_sub(carry_ms);
        let before_corrected = now_corrected.saturating_sub(carry_ms);
        self.drop_earlier(gid, before_corrected)?;
        let g = self.group_mut(gid)?;
        g.rec.invites.retain(|rule| rule.expires >= before_corrected);

        // Scrub expired inviter-only `node/invite_sk/<gid>/<hash>` entries.
        let expired_sks: Vec<[u8; 32]> = self
            .invite_sks
            .iter()
            .filter(|((g, _), sk)| g == gid && now_corrected >= sk.expires)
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

        // Scrub expired `node/admitting/<gid>/*` entries, never while a commit is posted or the group
        // has not yet advanced past `pending.epoch`.
        let (cur_epoch, has_posted) = {
            let g = self.group(gid)?;
            (g.mls.epoch(), g.mls.posted().is_some())
        };
        let adm_prefix = admitting_prefix(gid);
        for (raw_key, val) in self.provider.list_prefix(&adm_prefix)? {
            if let Ok(pending) = serde_json::from_slice::<PendingAdmission>(&val)
                && let Some((row_gid, row_epoch)) = parse_admitting_key(&raw_key)
                && now_corrected >= pending.expires
                && !has_posted
                && cur_epoch > pending.epoch
            {
                self.drop_admission(&AdmittingKey { gid: row_gid, epoch: row_epoch })?;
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
                let uncut = self
                    .group(gid)?
                    .author(&h.author.0, h.joined)
                    .is_some_and(|a| !a.ended && h.seq > a.cut);
                if record.plaintext.is_some() || uncut {
                    first = first.min(index);
                    continue;
                }
                let g = self.group_mut(gid)?;
                if let Some(author) = g.author_mut(&h.author.0, h.joined) {
                    author.servable.remove(h.seq);
                    author.sealed.remove(&h.seq);
                }
                self.unstore(gid, &record)?;
                self.scrub = true;
            }
        }
        let rec = &mut self.group_mut(gid)?.rec;
        rec.first = first;
        let keep = rec.keep.clone();
        rec.authors.retain(|a| {
            !a.ended
                || a.ended_at >= before
                || !a.servable.is_empty()
                || a.held != a.delivered
                || keep.iter().any(|k| k.key == a.key && k.joined == a.joined)
        });
        self.save(gid)
    }
}

/// Members of a subgroup (other than this session) that are no longer in its parent group, by leaf index.
fn subgroup_departed(st: &State, g: &G) -> Vec<u32> {
    let Some(sub) = g.mls.settings().subgroup else { return Vec::new() };
    let Some(parent) = st.groups.get(&sub.parent.0).filter(|p| p.mls.active()) else { return Vec::new() };
    let parent_keys: Vec<Vec<u8>> = parent.mls.members().into_iter().map(|m| m.key).collect();
    let me = st.me();
    g.mls.members().into_iter().filter(|m| m.key != me && !parent_keys.contains(&m.key)).map(|m| m.index).collect()
}

/// What a pass commits on the group as it stands, if anything: the Removes due, and this session's update.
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
    let cut = st.cut_for(gid, &change.remove)?;
    let members = g.mls.members();
    for m in members.iter().filter(|m| m.key != me) {
        let kept = |seq: &u64| cut.iter().any(|r| r.key.0 == m.key && r.seq >= *seq);
        match g.left(&m.key).filter(|(seq, _)| kept(seq)) {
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
    let update = own.leaf != leaf || g.rec.stirred && now() >= next(g, me);
    Ok((update || !change.remove.is_empty()).then_some(Change { leaf: Some(leaf), ..change }))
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

    async fn pass(self: &Arc<Self>, gid: &[u8]) -> Result<()> {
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
                let parent_ok = st.groups.get(&sub.parent.0).is_some_and(|p| p.mls.active());
                let departed = subgroup_departed(&st, g);
                let members_len = g.mls.members().len();
                let local_exit = !parent_ok || (!departed.is_empty() && members_len.saturating_sub(departed.len()) <= 1);
                if local_exit {
                    if members_len > 1 {
                        let sig = g.mls.leave(&st.session)?;
                        let leave = serde_json::to_value(Control::Leave { sig })?;
                        // Emit terminal Leave upload outside `held_queues` and `group_tasks` so the immediately
                        // following `ForgetGroup` does not erase it before upload runs; propagate errors so
                        // `gone()` never runs without emitting Leave.
                        self.send_with_mode(&mut st, gid, &leave, None, None, UploadMode::Terminal)?;
                    }
                    self.gone(&mut st, gid, None);
                    return Ok(());
                }
            }
            let tick = st.tick();
            let g = st.group(gid)?;
            if !g.rec.lost.is_empty() {
                let lost = Control::Lost { lost: g.rec.lost.clone() };
                self.send(&mut st, gid, &serde_json::to_value(lost)?, None, None)?;
                st.group_mut(gid)?.rec.lost.clear();
                st.save(gid)?;
            }
            let g = st.group(gid)?;
            let behind = g.rec.present < g.mls.epoch();
            if behind && tick >= g.rec.presented + PRESENT {
                self.send(&mut st, gid, &serde_json::to_value(Control::Present)?, None, None)?;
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
            let now_corr = corrected();
            let invite_sk_expire = st
                .invite_sks
                .iter()
                .filter(|((g_id, _), _)| g_id.as_slice() == gid)
                .map(|(_, sk)| now_local.saturating_add(sk.expires.saturating_sub(now_corr)))
                .min()
                .unwrap_or(u64::MAX);
            let g = st.group(gid)?;
            let present = if g.rec.present < g.mls.epoch() { g.rec.presented + PRESENT } else { u64::MAX };
            let next_at = if g.rec.stirred { next(g, st.me()) } else { u64::MAX }
                .min(present)
                .min(sole_expire)
                .min(invite_sk_expire);
            let pending = due(&st, g)?;
            let commit_kind = pending.map(|change| !change.remove.is_empty());
            if commit_kind.is_none() {
                st.expire(gid)?;
            }
            (commit_kind, next_at)
        };
        self.time(gid, next_at);
        let Some(removing) = commit_kind else {
            return Ok(());
        };
        // Before a scheduled update commit (not a removal), run 1 bounded current-epoch pull (`<= 5 s`).
        if !removing {
            self.carrier.pull_current(self, gid, UPDATE_PULL_TIMEOUT).await;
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
    fn time(self: &Arc<Self>, gid: &[u8], at: u64) {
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
    async fn expiry_passes_own_unkept_messages_and_starts_at_the_first_still_held() {
        use crate::{INVITE_VALID, Node};
        use lmk_core::provider::SqliteProvider;
        use serde_json::json;

        let net = TestNet::new();
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(9)).await.unwrap().0;
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(9)).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();
        bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        let own = alice.send(&gid.0, &json!({ "type": "message", "content": "unkept" }), None).await.unwrap();
        let old = bob.send(&gid.0, &json!({ "type": "message", "content": "old" }), None).await.unwrap();
        let recent = bob.send(&gid.0, &json!({ "type": "message", "content": "recent" }), None).await.unwrap();
        tokio::time::timeout(Duration::from_secs(30), async {
            while alice.message(&gid.0, &recent.0).unwrap().is_none() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        {
            let mut st = alice.inner.lock();
            let messages = st.messages(&gid.0).unwrap();
            let mut first = u64::MAX;
            for message in messages {
                let mut record = st.record(&gid.0, &message.id.0).unwrap().unwrap();
                if message.id != recent {
                    record.delivered.as_mut().unwrap().at = now() - days(8);
                }
                if record.plaintext.is_some() {
                    first = first.min(message.index);
                }
                st.store(&gid.0, &record).unwrap();
            }
            assert!(st.record(&gid.0, &own.0).unwrap().unwrap().plaintext.is_some());
            let recent_index = st.message(&gid.0, &recent.0).unwrap().unwrap().index;
            let old_rec = st.record(&gid.0, &old.0).unwrap().unwrap();
            let (old_seq, bob_joined) = (old_rec.header.seq, old_rec.header.joined);
            let own_rec = st.record(&gid.0, &own.0).unwrap().unwrap();
            let (own_seq, alice_joined) = (own_rec.header.seq, own_rec.header.joined);
            let recent_seq = st.record(&gid.0, &recent.0).unwrap().unwrap().header.seq;
            st.group_mut(&gid.0).unwrap().summary.clear_dirty_and_reset();
            // F01: un-cut peer messages MUST NOT expire past carry while seq > author.cut.
            st.expire(&gid.0).unwrap();
            assert!(st.record(&gid.0, &old.0).unwrap().is_some(), "un-cut peer message must not expire");
            assert!(st.group(&gid.0).unwrap().current(&bob.key().0).unwrap().sealed.contains_key(&old_seq));
            // Once Bob's cut covers `old_seq`, `old` expires while un-cut `own` is skipped and `first` stays at `own`.
            st.group_mut(&gid.0).unwrap().author_mut(&bob.key().0, bob_joined).unwrap().cut = old_seq;
            st.expire(&gid.0).unwrap();
            assert!(st.record(&gid.0, &old.0).unwrap().is_none(), "a cut expired message is dropped past own unkept");
            let g = st.group(&gid.0).unwrap();
            // Rule 3: expire() NEVER sets summary_dirty.
            assert!(!g.summary.is_dirty() && !g.current(&bob.key().0).unwrap().sealed.contains_key(&old_seq));
            assert!(st.message(&gid.0, &own.0).unwrap().is_some());
            assert!(st.message(&gid.0, &recent.0).unwrap().is_some());
            assert_eq!(st.group(&gid.0).unwrap().rec.first, first);
            for message in st.messages(&gid.0).unwrap() {
                let mut record = st.record(&gid.0, &message.id.0).unwrap().unwrap();
                record.plaintext = None;
                st.store(&gid.0, &record).unwrap();
            }
            let me = st.me().to_vec();
            st.group_mut(&gid.0).unwrap().author_mut(&me, alice_joined).unwrap().cut = own_seq;
            st.expire(&gid.0).unwrap();
            assert_eq!(st.group(&gid.0).unwrap().rec.first, recent_index);
            assert_eq!(st.messages(&gid.0).unwrap().iter().map(|m| &m.id).collect::<Vec<_>>(), [&recent]);
            let mut record = st.record(&gid.0, &recent.0).unwrap().unwrap();
            record.delivered.as_mut().unwrap().at = now() - days(8);
            st.store(&gid.0, &record).unwrap();
            st.group_mut(&gid.0).unwrap().author_mut(&bob.key().0, bob_joined).unwrap().cut = recent_seq;
            st.expire(&gid.0).unwrap();
            assert_eq!(st.group(&gid.0).unwrap().rec.first, recent_index + 1);
            assert!(st.messages(&gid.0).unwrap().is_empty());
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
        for lost in [true, false] {
            alice.inner.timers.lock().unwrap().clear();
            {
                let mut st = alice.inner.lock();
                let g = st.group_mut(&gid.0).unwrap();
                while g.sending.take(0, 1.0, u64::MAX) {}
                g.rec.lost = if lost { vec![seqs(b"other", 0, &[1])] } else { Vec::new() };
                (g.rec.present, g.rec.presented) = (0, 0);
                st.save(&gid.0).unwrap();
            }
            alice.inner.duties(&gid.0);
            let warn = tokio::time::timeout(Duration::from_secs(5), events.recv()).await.unwrap().unwrap();
            assert!(matches!(&warn, Event::Warning { group: Some(group), text } if *group == gid && text.starts_with("rate:")), "{warn:?}");
            let due = alice.inner.timers.lock().unwrap().get(&gid.0).copied();
            assert!(due.is_some_and(|due| due.abs_diff(now() + RETRY) < 5_000), "lost={lost}: {due:?}");
            while alice.inner.passing.lock().unwrap().contains_key(&gid.0) {
                sleep(Duration::from_millis(1)).await;
            }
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

    /// F01: 3-member >7d offline `Cut` + `State::expire()` -> reseal -> `Cut` advances cleanly once the offline
    /// 3rd member is removed (or exempt past `carry`).
    #[tokio::test(flavor = "multi_thread")]
    async fn f01_three_member_over_carry_expire_reseal_cut_advances_cleanly() {
        use crate::{INVITE_VALID, Node};
        use lmk_core::provider::SqliteProvider;
        use serde_json::json;

        let net = TestNet::new();
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
        let carol = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();
        bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        carol.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.caught_up(&gid.0).await.unwrap();
        bob.caught_up(&gid.0).await.unwrap();
        carol.caught_up(&gid.0).await.unwrap();

        // Carol goes offline.
        carol.shutdown().await.unwrap();

        // Alice sends a message; Bob delivers it.
        let msg_id = alice.send(&gid.0, &json!({ "type": "message", "content": "uncut-7d" }), None).await.unwrap();
        let msg_seq = alice.message(&gid.0, &msg_id.0).unwrap().unwrap().seq;
        tokio::time::timeout(Duration::from_secs(15), async {
            while bob.message(&gid.0, &msg_id.0).unwrap().is_none() {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();

        // Backdate Bob's delivered record past `carry` (8 days ago) and invoke `st.expire()` on Bob!
        {
            let mut st = bob.inner.lock();
            let mut rec = st.record(&gid.0, &msg_id.0).unwrap().unwrap();
            assert_eq!(rec.header.seq, msg_seq);
            rec.delivered.as_mut().unwrap().at = now() - days(8);
            st.store(&gid.0, &rec).unwrap();
            st.expire(&gid.0).unwrap();
            // F01: Bob MUST NOT delete un-cut msg_seq or clear author.sealed[msg_seq]!
            assert!(st.record(&gid.0, &msg_id.0).unwrap().is_some(), "un-cut peer record must survive expire()");
            assert!(
                st.group(&gid.0).unwrap().current(&alice.key().0).unwrap().sealed.contains_key(&msg_seq),
                "author.sealed[seq] must survive expire() while seq > cut"
            );
        }

        // Advance epoch (Carol still offline within carry so cut stays below msg_seq; no bulk reseal under Path B).
        let d = Bytes(ed25519_dalek::SigningKey::from_bytes(&[55; 32]).verifying_key().to_bytes().to_vec());
        alice.change_settings(&gid.0, |s| s.admitted.push(d.clone())).await.unwrap();
        bob.caught_up(&gid.0).await.unwrap();

        // Wait for Alice to hold Bob's verified R1 Summary confirming `msg_seq` in `Summary.held`.
        let alice_key = alice.key();
        let bob_key = bob.key();
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let confirmed = {
                    let st = alice.inner.lock();
                    let g = st.group(&gid.0).unwrap();
                    let bob_joined = g.mls.joined(&bob_key.0).unwrap();
                    let alice_joined = g.mls.joined(&alice_key.0).unwrap();
                    g.summaries.get(&(bob_key.clone(), bob_joined)).is_some_and(|cs| {
                        cs.summary.held.iter().any(|s| s.key == alice_key && s.joined == alice_joined && s.seqs.contains(msg_seq))
                    })
                };
                if confirmed {
                    break;
                }
                sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();

        // Remove offline Carol -> Cut MUST now advance cleanly past Alice's msg_seq!
        let carol_key = {
            let st = alice.inner.lock();
            st.members(&gid.0)
                .unwrap()
                .into_iter()
                .find(|m| m.key != alice_key && m.key != bob_key)
                .unwrap()
                .key
        };
        alice.remove(&gid.0, &[carol_key]).await.unwrap();
        bob.caught_up(&gid.0).await.unwrap();

        {
            let st = bob.inner.lock();
            let alice_cut = st.group(&gid.0).unwrap().current(&alice_key.0).unwrap().cut;
            assert!(alice_cut >= msg_seq, "Cut must advance past Alice's msg_seq {msg_seq} (got {alice_cut})");
        }
        assert!(alice.only_here(&gid.0).unwrap().is_empty(), "Alice's only_here must clear after Cut advances");

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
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
        // Simulate local clock running 2 days ahead of service clock (`corrected() == now() - 2d`).
        let local_now = now();
        heard(local_now, local_now, local_now - days(2));
        let rule_exp = corrected().saturating_sub(days(6)); // 6d old by service clock (< 7d carry), 8d old by local clock (> 7d)!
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
        // Reset clock offset back to 0 so sibling tests aren't affected.
        let t = now();
        heard(t, t, t);
        alice.shutdown().await.unwrap();
    }

    /// Path B Gate 7 (B7): Subgroup `local_exit` MUST propagate `send_with_mode(..., UploadMode::Terminal)` errors
    /// instead of forgetting the subgroup without emitting `Control::Leave`, and succeed cleanly on retry.
    #[tokio::test(flavor = "multi_thread")]
    async fn path_b_gate7_terminal_leave_does_not_forget_on_send_error() {
        use crate::held::Bucket;
        use crate::{INVITE_VALID, Node, SendError};
        use lmk_core::provider::SqliteProvider;
        use lmk_proto::group::{Settings, Subgroup};

        let net = TestNet::new();
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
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

        // Remove parent group directly via `forget()` (without triggering `gone()`/`Work::Duties`) so we can drive
        // `alice.inner.pass(&sub_gid)` deterministically while keeping `send_out` and carrier alive!
        {
            let mut st = alice.inner.lock();
            alice.inner.forget(&mut st, &parent_gid.0).unwrap();
            let g = st.group_mut(&sub_gid.0).unwrap();
            while g.sending.take(0, 1.0, u64::MAX) {}
        }

        // Attempt 1: sending bucket exhausted -> `send_with_mode` fails with `SendError::Rate`, subgroup NOT forgotten!
        let err = alice.inner.pass(&sub_gid.0).await.unwrap_err();
        assert!(matches!(err.downcast_ref::<SendError>(), Some(SendError::Rate)), "expected SendError::Rate, got {err:#}");
        assert!(alice.groups().contains(&sub_gid), "subgroup must NOT be forgotten when terminal Leave send fails");

        // Attempt 2: refill sending bucket -> `pass` emits terminal `Control::Leave`, forgets subgroup, and Bob sees it!
        {
            let mut st = alice.inner.lock();
            st.group_mut(&sub_gid.0).unwrap().sending = Bucket::default();
        }
        alice.inner.pass(&sub_gid.0).await.unwrap();
        assert!(!alice.groups().contains(&sub_gid), "subgroup must be forgotten once terminal Leave succeeds");

        // Bob either still has Alice marked left or already processed Alice's terminal Leave and removed Alice!
        tokio::time::timeout(Duration::from_secs(10), async {
            while !bob.left(&sub_gid.0, &alice.key().0).unwrap_or(false)
                && bob.members(&sub_gid.0).unwrap().iter().any(|m| m.key == alice.key())
            {
                sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("Bob must receive Alice's terminal Control::Leave after retry");

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }
}
