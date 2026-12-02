//! The node's public API, but for admission (`admission`) and the carrier helpers (`carrier`).

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail, ensure};
use lmk_core::group::{Change, Group};
use lmk_membership::Expired;
use lmk_proto::Bytes;
use lmk_proto::directory::{self, Directory};
use lmk_proto::group::{Carrier, Control, Service, Settings};
use serde_json::Value;

use crate::logs::Check;
use crate::{G, Leave, Member, Message, Node, Rec, Seen, SendError, State, Work, now};

/// What a member that is no admin is told as it asks what only admins do.
const NOT_ADMIN: &str = "this session is no admin of the group: only its admins (`admins` lists them) remove members, and change its admins, admitted devices, and carrier";

impl Node {
    /// Stops all carrier and background tasks, zeroizes in-memory keys, and closes the provider.
    pub async fn shutdown(&self) -> Result<()> {
        // Fence new task spawns, abort every node & carrier task, and await full task exit BEFORE closing
        // `st.provider` (so no stopping worker thread can hit `st.provider.close()`'s empty in-memory DB).
        self.inner.shutdown.store(true, std::sync::atomic::Ordering::SeqCst);
        loop {
            let mut handles: Vec<_> = self.inner.tasks.lock().unwrap().drain(..).collect();
            for h in &handles {
                h.abort();
            }
            handles.extend(self.inner.carrier.abort_all());
            if handles.is_empty() {
                break;
            }
            for h in handles {
                let _ = h.await;
            }
        }
        // Not a step (`lock`), which commits when it ends: after the close.
        let mut st = self.inner.state.lock().unwrap();
        st.groups.clear();
        st.invite_sks.clear();
        st.pending_joins.clear();
        st.pending_welcomes.clear();
        st.provider.close()
    }

    /// This session's key: its MLS signature key.
    pub fn key(&self) -> Bytes {
        Bytes(self.inner.read_state().session.key().to_vec())
    }

    pub fn groups(&self) -> Vec<Bytes> {
        self.inner.read_state().groups.keys().map(|gid| Bytes(gid.clone())).collect()
    }

    pub fn settings(&self, gid: &[u8]) -> Result<Settings> {
        Ok(self.inner.read_state().group(gid)?.mls.settings())
    }

    /// The consensus-bound single carrier base URL for `gid`'s current epoch.
    pub fn carrier(&self, gid: &[u8]) -> Result<String> {
        Ok(self.inner.read_state().group(gid)?.mls.carrier().to_owned())
    }

    pub fn epoch(&self, gid: &[u8]) -> Result<u64> {
        Ok(self.inner.read_state().group(gid)?.mls.epoch())
    }

    pub fn members(&self, gid: &[u8]) -> Result<Vec<Member>> {
        self.inner.read_state().members(gid)
    }

    /// Each member, with when it was last passively seen (`max(at)` across opened `HeldInline`, `Intro`, and applied
    /// `Commit` `by`): none for this session, and for a member not yet observed.
    pub fn presence(&self, gid: &[u8]) -> Result<Vec<(Member, Option<Seen>)>> {
        let st = self.inner.read_state();
        let me = st.me();
        let g = st.group(gid)?;
        let members = st.members(gid)?;
        Ok(members
            .into_iter()
            .map(|m| {
                let seen = if m.key.0 == me {
                    None
                } else {
                    g.rec.last_seen.get(&m.key).map(|&at| Seen { at, connected: false })
                };
                (m, seen)
            })
            .collect())
    }

    /// A new group (or subgroup when `settings.subgroup.is_some()`) with this session its only member.
    ///
    /// Resolves the initial consensus-bound single carrier URL:
    /// - Subgroup: inherits its parent group's current `g.mls.carrier()`.
    /// - `Carrier::Mailbox { url }`: uses `url`.
    /// - `Carrier::Directory`: uses persisted verified `dir_carrier` for `domain`, or `Directory::builtin` (when
    ///   matching `lmk_proto::links::DOMAIN`), or `https://<domain>`.
    pub fn create(&self, settings: Settings) -> Result<Bytes> {
        let (gid, uses_directory) = {
            let mut st = self.inner.lock();
            let st = &mut *st;
            let initial_carrier = if let Some(sub) = &settings.subgroup {
                st.groups
                    .get(&sub.parent.0)
                    .filter(|p| p.mls.active())
                    .context("parent group is not active")?
                    .mls
                    .carrier()
                    .to_owned()
            } else {
                match &settings.carrier {
                    Some(Carrier::Mailbox { url, .. }) => url.clone(),
                    Some(Carrier::Directory) => {
                        let Service::Serve { domain, key, .. } = &settings.membership else {
                            bail!("unsupported membership service authority");
                        };
                        let key_arr = <[u8; 32]>::try_from(key.0.as_slice()).ok();
                        if let Some(key_arr) = key_arr
                            && let Some(dc) = st.dir_carriers.get(&(domain.clone(), key_arr))
                        {
                            dc.url.clone()
                        } else if domain == lmk_proto::links::DOMAIN {
                            Directory::builtin().carrier(domain)
                        } else {
                            directory::carrier_url(domain)
                        }
                    }
                    Some(Carrier::Newer(_)) => bail!("unsupported carrier kind"),
                    None => bail!("a top-level group must set a carrier"),
                }
            };
            let now = now();
            let gid = st.add_group_atomic(
                |provider, session| Group::create(provider, session, &settings, &initial_carrier),
                Rec { updated: now, created: now, ..Rec::default() },
            )?;
            let uses_directory = matches!(st.effective_carrier(&gid), Some(Carrier::Directory) | None);
            (gid, uses_directory)
        };
        if uses_directory {
            let inner = self.inner.clone();
            self.inner.spawn(async move {
                inner.refresh_directories().await;
            });
        }
        Ok(Bytes(gid))
    }

    /// Whether the member with key `key` is an admin of the group: by its key, or by the device that certified it.
    pub fn admin(&self, gid: &[u8], key: &[u8]) -> Result<bool> {
        Ok(self.inner.read_state().group(gid)?.mls.admin(key))
    }

    /// Changes the group's admins, admitted devices, or carrier as `edit` does, in one commit, as an admin. Returns
    /// whether it committed: not once they are as `edit` leaves them.
    pub async fn change_settings(&self, gid: &[u8], edit: impl Fn(&mut Settings)) -> Result<bool> {
        self.ensure_admin(gid)?;
        let carrier_will_change = {
            let st = self.inner.read_state();
            let current = st.group(gid)?.mls.settings();
            let mut next = current.clone();
            edit(&mut next);
            next.carrier != current.carrier
        };
        let _fast = carrier_will_change.then(|| self.inner.begin_fast_commit(gid));
        let change = |st: &State, g: &G| {
            ensure!(g.mls.admin(st.me()), NOT_ADMIN);
            let mut settings = g.mls.settings();
            edit(&mut settings);
            Ok((settings != g.mls.settings()).then(|| Change { settings: Some(settings), ..Change::default() }))
        };
        Ok(self.inner.commit(gid, change).await?.is_some())
    }

    /// Sets a top-level group's carrier mode and active consensus-bound carrier URL, as an admin.
    /// When `target` is `Carrier::Directory`, actively resolves `/.well-known/letmeknow.json` first (persisting with
    /// fresh `verified_at` and failing clearly if unreachable and uncached) and commits whenever either
    /// `settings.carrier` or the resolved consensus carrier URL differs from the group's current epoch.
    pub async fn set_carrier(&self, gid: &[u8], target: Carrier) -> Result<bool> {
        self.ensure_admin(gid)?;
        let settings = self.settings(gid)?;
        ensure!(
            settings.subgroup.is_none(),
            "a subgroup inherits its parent group's carrier; change the parent group's carrier instead"
        );
        let (target, desired_url) = match target {
            Carrier::Mailbox { url, rest } => {
                let canonical = lmk_proto::carrier::check_carrier_url(&url)?;
                (Carrier::Mailbox { url: canonical.clone(), rest }, canonical)
            }
            Carrier::Directory => {
                let Service::Serve { domain, key, .. } = settings.membership else {
                    bail!("unsupported membership service authority");
                };
                let key_arr: [u8; 32] = key.0.as_slice().try_into().context("a service key is 32 bytes")?;
                let url = self.inner.resolve_directory_url_strict(&domain, &key_arr, gid).await?;
                (Carrier::Directory, url)
            }
            Carrier::Newer(_) => bail!("unsupported carrier kind"),
        };
        let _fast = self.inner.begin_fast_commit(gid);
        let change = move |st: &State, g: &G| {
            ensure!(g.mls.admin(st.me()), NOT_ADMIN);
            let mut next_settings = g.mls.settings();
            next_settings.carrier = Some(target.clone());
            let settings_changed = next_settings != g.mls.settings();
            let url_changed = desired_url != g.mls.carrier();
            if !settings_changed && !url_changed {
                return Ok(None);
            }
            Ok(Some(Change {
                settings: settings_changed.then_some(next_settings),
                carrier: desired_url.clone(),
                ..Change::default()
            }))
        };
        Ok(self.inner.commit(gid, change).await?.is_some())
    }

    fn ensure_admin(&self, gid: &[u8]) -> Result<()> {
        let st = self.inner.read_state();
        ensure!(st.group(gid)?.mls.admin(st.me()), NOT_ADMIN);
        Ok(())
    }

    /// Removes members, in one commit, as an admin. Returns whether this session's commit removed any, which it need not
    /// once others' removed them all.
    pub async fn remove(&self, gid: &[u8], keys: &[Bytes]) -> Result<bool> {
        self.ensure_admin(gid)?;
        let members = self.inner.read_state().group(gid)?.mls.members();
        ensure!(keys.iter().all(|key| members.iter().any(|m| m.key == key.0)), "not a member");
        let _fast = self.inner.begin_fast_commit(gid);
        let remove = |st: &State, g: &G| {
            ensure!(g.mls.admin(st.me()), NOT_ADMIN);
            let remove: Vec<u32> = g.mls.members().into_iter().filter(|m| keys.iter().any(|key| key.0 == m.key)).map(|m| m.index).collect();
            Ok((!remove.is_empty()).then(|| Change { remove, ..Change::default() }))
        };
        Ok(self.inner.commit(gid, remove).await?.is_some())
    }

    /// Removes every other member, in one commit, as an admin: the group is then this session's alone.
    pub async fn remove_others(&self, gid: &[u8]) -> Result<()> {
        self.ensure_admin(gid)?;
        let _fast = self.inner.begin_fast_commit(gid);
        let others = |st: &State, g: &G| {
            ensure!(g.mls.admin(st.me()), NOT_ADMIN);
            let remove: Vec<u32> = g.mls.members().into_iter().map(|m| m.index).filter(|index| *index != g.mls.own_index()).collect();
            Ok((!remove.is_empty()).then(|| Change { remove, ..Change::default() }))
        };
        self.inner.commit(gid, others).await?;
        Ok(())
    }

    /// Whether this session asked to leave the group, which it is in until a member removes it.
    pub fn leaving(&self, gid: &[u8]) -> bool {
        self.inner.read_state().groups.get(gid).is_some_and(|g| g.rec.leaving)
    }

    pub fn left(&self, gid: &[u8], key: &[u8]) -> Result<bool> {
        Ok(self.inner.read_state().group(gid)?.left(key).is_some())
    }

    /// Sets what this session says of itself to the group, signed, and uploads it to the group's current carrier tag.
    pub fn set_intro(&self, gid: &[u8], text: Option<String>) -> Result<()> {
        self.inner.lock().introduce(gid, text)
    }

    /// Each member's intro of the group, by session key.
    pub fn intros(&self, gid: &[u8]) -> Result<BTreeMap<Bytes, String>> {
        let st = self.inner.read_state();
        Ok(st.group(gid)?.intros().filter_map(|(intro, _)| Some((intro.member, intro.text?))).collect())
    }

    /// Sends this session's `leave`, which carries its leave, and marks the group as one it leaves: the others remove it
    /// once they deliver the `leave`, and it is in the group until then. Re-sends a fresh `Control::Leave` in the
    /// current epoch if a previous `leave` failed closed or aged past `PAST_EPOCHS = 1`. Forgets a group it is alone
    /// in. Returns the `leave`'s id; none once this session is out of the group.
    pub fn leave(&self, gid: &[u8]) -> Result<Option<Bytes>> {
        let mut st = self.inner.lock();
        let g = st.group(gid)?;
        let me = st.me().to_vec();
        if g.mls.members().len() == 1 {
            self.inner.gone_checked(&mut st, gid, None)?;
            return Ok(None);
        }
        let joined = g.mls.joined(&me).context("a member of its group")?;
        let current_epoch = g.mls.epoch();
        let live_id = match g.left(&me) {
            Some((seq, _)) => match st.record_at(gid, &me, joined, seq)? {
                Some(rec) if !rec.send_failed && rec.header.epoch.saturating_add(1) >= current_epoch => Some(rec.id),
                _ => None,
            },
            None => None,
        };
        let id = match live_id {
            Some(id) => id,
            None => {
                let leave = serde_json::to_value(Control::Leave { sig: g.mls.leave(&st.session)? })?;
                let saved_leaves = st.group(gid)?.rec.leaves.clone();
                st.group_mut(gid)?.rec.leaves.retain(|(by, at, _, _)| by.0 != me || *at != joined);
                match self.inner.send(&mut st, gid, &leave, None, None) {
                    Ok(id) => id,
                    Err(err) => {
                        st.group_mut(gid)?.rec.leaves = saved_leaves;
                        return Err(err);
                    }
                }
            }
        };
        st.group_mut(gid)?.rec.leaving = true;
        st.save(gid)?;
        Ok(Some(id))
    }

    /// Takes members' leaves from outside, as this session's machine keeps them: of each of a member of one of this
    /// session's groups at that `joined` whose signature holds, its duties remove that member. Answers those of this
    /// session's groups that name no member at that `joined`, of an epoch this session reached: that membership ended.
    pub fn take_leaves(&self, leaves: Vec<Leave>) -> Result<Vec<Leave>> {
        let mut st = self.inner.lock();
        let mut ended = Vec::new();
        for leave in leaves {
            let Some(g) = st.groups.get_mut(&leave.group.0) else { continue };
            if g.mls.joined(&leave.key.0) != Some(leave.joined) {
                if leave.joined <= g.mls.epoch() {
                    ended.push(leave);
                }
            } else if g.mls.left(&leave.key.0, &leave.sig.0) {
                g.rec.leaves.retain(|(key, joined, _, _)| *key != leave.key || *joined != leave.joined);
                g.rec.leaves.push((leave.key, leave.joined, 0, leave.sig));
                st.save(&leave.group.0)?;
                self.inner.work.send(Work::Duties(leave.group.0)).ok();
            }
        }
        Ok(ended)
    }

    /// Sends a held payload, a reply to the delivered message `reply_to` if given.
    pub async fn send(&self, gid: &[u8], payload: &Value, reply_to: Option<&[u8]>) -> Result<Bytes> {
        self.send_pinned(gid, payload, reply_to, None).await
    }

    /// Sends a held payload; when `pinned` is set, refreshes strictly against the membership service (bypassing the
    /// `REFRESH_TTL` cache and failing closed if unreachable) and aborts before sealing if any member outside `pinned`
    /// is in the group or none of `pinned` remain.
    pub async fn send_pinned(&self, gid: &[u8], payload: &Value, reply_to: Option<&[u8]>, pinned: Option<&[Bytes]>) -> Result<Bytes> {
        let check = if pinned.is_some() { Check::Strict } else { Check::Cached };
        loop {
            let cleared = self.inner.refresh(gid, check).await?;
            let retry_behind = {
                let mut st = self.inner.lock();
                let g = st.group(gid)?;
                let id = g.rec.log.0.clone();
                let fenced = g.catchup_fence_at.is_some();
                let log = st.log(&id)?;
                if log.lapsed.is_some() {
                    return Err(SendError::LetGo.into());
                }
                if id == cleared.log
                    && st.at_head(gid)
                    && !fenced
                    && !log.stale()
                    && !log.behind_seen()
                    && (cleared.direct || !log.contradicted)
                {
                    return self.inner.send(&mut st, gid, payload, reply_to, pinned);
                }
                id == cleared.log && (!st.at_head(gid) || fenced || log.behind_seen())
            };
            if retry_behind {
                self.inner.caught_up(gid).await.map_err(|e| if e.is::<Expired>() { SendError::LetGo.into() } else { e })?;
            }
        }
    }

    /// A held message of the group this session delivered.
    pub fn message(&self, gid: &[u8], id: &[u8]) -> Result<Option<Message>> {
        self.inner.read_state().message(gid, id)
    }

    /// The group's held messages this session delivered and holds, in delivery order.
    pub fn messages(&self, gid: &[u8]) -> Result<Vec<Message>> {
        self.inner.read_state().messages(gid)
    }

    /// Replaces a held message's payload, as when its text is forgotten.
    pub fn redact(&self, gid: &[u8], id: &[u8], payload: Value) -> Result<()> {
        let mut st = self.inner.lock();
        let Some(mut record) = st.record(gid, id)? else { return Ok(()) };
        record.header.payload = payload;
        st.store(gid, &record)?;
        st.scrub = true;
        Ok(())
    }

    /// Leaves in this session's files no copy of what it deleted.
    pub fn scrub(&self) -> Result<()> {
        self.inner.lock().scrub = true;
        Ok(())
    }

    /// Deletes a durable group-independent notification (`Event::SendFailed` or `Event::Removed`, together with
    /// any per-message `node/notify_msg/<event_id_be>/*` rows) once the consumer has durably persisted it (e.g.
    /// synced to `log.jsonl` and `held`), so it is not replayed on restart.
    pub fn ack_notification(&self, event_id: u64) -> Result<()> {
        if event_id == 0 {
            return Ok(());
        }
        let mut st = self.inner.lock();
        st.quiet = true;
        let key = crate::carrier::notify_key(event_id);
        let msg_prefix = crate::carrier::notify_msg_prefix(event_id);
        let sp = st.provider.begin_savepoint()?;
        let deleted = (|| -> Result<bool> {
            let had_notify = st.provider.get(&key)?.is_some();
            if had_notify {
                st.provider.delete(&key)?;
            }
            let deleted_msgs = st.provider.delete_prefix(&msg_prefix)?;
            Ok(had_notify || deleted_msgs > 0)
        })();
        if crate::resolve_savepoint(sp, "acknowledging a notification", deleted)? {
            st.scrub = true;
        }
        st.emitted_notify_ids.remove(&event_id);
        Ok(())
    }

    /// Waits until this session has read the group's logs on to their heads, through each epoch a commit moves it to.
    pub async fn caught_up(&self, gid: &[u8]) -> Result<()> {
        self.inner.caught_up(gid).await
    }

    /// Like [`Node::caught_up`], and stamps the refresh cache on a clean terminal read of the current epoch's log so a
    /// following [`Node::send`] does not need an extra `/heads` round trip.
    pub async fn caught_up_verified(&self, gid: &[u8]) -> Result<()> {
        self.inner.caught_up_with(gid, true).await
    }

    /// The reference of a group's current log, its epoch's, at its membership service.
    pub fn log(&self, gid: &[u8]) -> Result<Bytes> {
        Ok(self.inner.read_state().group(gid)?.rec.log.clone())
    }

    /// Reads a group's logs from their service through the current one's end, applying what they hold.
    pub async fn read_group(&self, gid: &[u8]) -> Result<()> {
        self.inner.read_group(gid).await
    }
}

#[cfg(test)]
mod tests {
    use lmk_core::provider::SqliteProvider;

    use crate::Node;
    use crate::test_support::TestNet;

    /// Round 3 Astra H1 + Opus L13b: Injecting a SQLite write failure on the first `node/rec/` write inside
    /// `Node::create` MUST roll back BOTH SQLite (MLS group, epoch keys, log) AND in-memory `st.groups`/`st.logs`
    /// atomically so a subsequent `Node::create` + full restart opens cleanly without phantom-group bricking!
    #[tokio::test(flavor = "multi_thread")]
    async fn r3_astra_h1_create_failed_rec_write_rolls_back_atomically_and_restart_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("alice.db");
        let net = TestNet::new();

        let (alice, _) = Node::start(SqliteProvider::open(&db_path).unwrap(), net.config(1)).await.unwrap();
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER fail_first_rec_write BEFORE INSERT ON lmk
             WHEN substr(NEW.key, 1, 11) = CAST('node/group/' AS BLOB)
             BEGIN
                 SELECT RAISE(ABORT, 'injected create node/group Rec failure');
             END;",
        )
        .unwrap();

        let err = alice.create(net.settings()).unwrap_err();
        assert!(
            format!("{err:#}").contains("injected create node/group Rec failure"),
            "expected injected Rec failure, got: {err:#}"
        );
        assert!(alice.groups().is_empty(), "Astra H1: failed create() must roll back in-memory st.groups");
        assert!(
            alice.inner.read_state().logs.is_empty(),
            "Astra H1: failed create() must roll back in-memory st.logs"
        );
        let persisted_groups: i64 = conn
            .query_row("SELECT count(*) FROM lmk WHERE key = CAST('node/groups' AS BLOB)", [], |r| r.get(0))
            .unwrap();
        let persisted_epochs: i64 = conn
            .query_row(
                "SELECT count(*) FROM lmk WHERE substr(key, 1, 19) = CAST('node/carrier/epoch/' AS BLOB)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(persisted_groups, 0, "Astra H1: failed create() must not commit node/groups");
        assert_eq!(persisted_epochs, 0, "Astra H1: failed create() must roll back epoch keys");

        // Drop the trigger -> subsequent create() and full restart MUST succeed cleanly!
        conn.execute_batch("DROP TRIGGER fail_first_rec_write;").unwrap();
        drop(conn);

        let gid = alice.create(net.settings()).unwrap();
        assert_eq!(alice.groups(), vec![gid.clone()]);
        alice.shutdown().await.unwrap();

        let (reopened, _) = Node::start(SqliteProvider::open(&db_path).unwrap(), net.config(1))
            .await
            .expect("Astra H1: session must reopen cleanly after failed create() + subsequent create()");
        assert_eq!(reopened.groups(), vec![gid]);
        reopened.shutdown().await.unwrap();
    }
}
