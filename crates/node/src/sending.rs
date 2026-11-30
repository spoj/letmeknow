//! Sending held messages over S&F carriers: a send is sealed, saved, delivered locally, and queued for serialized
//! `seq`-ordered upload to the group's current-epoch carrier tag. The author keeps its plaintext until a commit's cut
//! keeps it, and `unheld()` relies strictly on verified persisted peer `Summary` frames for the CURRENT epoch.

use anyhow::{Context, Result};
use lmk_core::group::{FRAMING, MAX_MESSAGE};
use lmk_proto::Bytes;
use lmk_proto::group::{Control, type_of};
use lmk_proto::held::{self, Header, Ref};
use lmk_proto::peer::Summary;
use lmk_proto::sf;
use serde_json::Value;

use crate::carrier::{CarrierOp, REUPLOAD_BACKOFF_MS, Upload, UploadCompletion};
use crate::held::Record;
use crate::{Inner, SendError, State, days, now};

/// Whether a held message upload enters the per-`(gid, epoch)` serialized queue (`Queued`) or runs as a
/// standalone node-scoped upload that survives `ForgetGroup` (`Terminal`, used for terminal `Control::Leave`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UploadMode {
    Queued,
    Terminal,
}

impl State {
    /// Verified persisted summaries from other current members strictly for the group's CURRENT epoch.
    pub(crate) fn current_epoch_summaries(&self, gid: &[u8]) -> Result<Vec<&Summary>> {
        let g = self.group(gid)?;
        let (me, epoch) = (self.me(), g.mls.epoch());
        Ok(g.summaries
            .values()
            .map(|h| &h.summary)
            .filter(|s| {
                s.member.0 != me
                    && s.epoch == epoch
                    && g.mls.joined(&s.member.0) == Some(s.joined)
            })
            .collect())
    }

    /// Other current members whose persisted verified Summary confirms holding `(author_key, author_joined, seq)`
    /// sealed in the CURRENT epoch.
    pub(crate) fn holders_of_author(&self, gid: &[u8], author_key: &[u8], author_joined: u64, seq: u64) -> Result<Vec<Bytes>> {
        let holds = |s: &&Summary| {
            s.sealed
                .iter()
                .any(|x| x.key.0 == author_key && x.joined == author_joined && x.seqs.contains(seq))
        };
        Ok(self.current_epoch_summaries(gid)?.into_iter().filter(holds).map(|s| s.member.clone()).collect())
    }

    /// Other current members whose persisted verified Summary confirms holding this session's message `seq` sealed in
    /// the CURRENT epoch.
    #[allow(dead_code)]
    pub(crate) fn holders_of(&self, gid: &[u8], seq: u64) -> Result<Vec<Bytes>> {
        let me = self.me();
        let joined = self.group(gid)?.mls.joined(me).context("a member of its group")?;
        self.holders_of_author(gid, me, joined, seq)
    }

    /// 1B All-Members Cut Rule: whether EVERY staying entitled member (other than `author_key`, active within `carry`
    /// days) holds `(author_key, author_joined, record.header.seq)` sealed in the CURRENT epoch — meaning each such
    /// member is either `me` (the committer, who already holds `record` sealed in `current_epoch`) OR has a verified
    /// current-epoch `Summary` listing `(author_key, author_joined, seq)`.
    ///
    /// Members absent longer than `carry` days (`last_activity + carry_ms < now`) are exempt so a permanently offline
    /// member never deadlocks cuts.
    pub(crate) fn all_active_entitled_hold(
        &self,
        gid: &[u8],
        author_key: &[u8],
        author_joined: u64,
        record: &Record,
        removing: &[u32],
    ) -> Result<bool> {
        let g = self.group(gid)?;
        let me = self.me();
        let now_ms = now();
        let carry_ms = days(g.mls.settings().carry);
        let members = g.mls.members();
        let added = g.mls.added();

        let last_activity = |member_key: &[u8]| -> u64 {
            let seen = g.rec.last_seen.get(&Bytes(member_key.to_vec())).copied();
            let joined_at = added.iter().rev().find(|a| a.member.0 == member_key).map(|a| a.at);
            seen.into_iter().chain(joined_at).max().unwrap_or(g.rec.created)
        };

        let holders = self.holders_of_author(gid, author_key, author_joined, record.header.seq)?;
        for m in &members {
            if m.key == author_key || m.key == me || removing.contains(&m.index) {
                continue;
            }
            // Entitled iff joined on or before the epoch the message was sent in.
            let Some(joined) = g.mls.joined(&m.key) else { continue };
            if joined > record.header.epoch {
                continue;
            }
            // Exempt members absent longer than `carry` days so permanently dead peers never deadlock cuts.
            if last_activity(&m.key).saturating_add(carry_ms) < now_ms {
                continue;
            }
            if !holders.iter().any(|h| h.0 == m.key) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether this session's message still waits for at least one staying active entitled member to confirm holding it
    /// sealed in the current epoch (1B all-members cut rule).
    pub(crate) fn unheld(&self, gid: &[u8], record: &Record, removing: &[u32]) -> Result<bool> {
        Ok(!self.all_active_entitled_hold(gid, &record.header.author.0, record.header.joined, record, removing)?)
    }

    /// This session's chat messages of its latest membership of the group that no cut kept, by id.
    pub(crate) fn not_kept(&self, gid: &[u8]) -> Result<Vec<Bytes>> {
        let me = self.me();
        let Some(mine) = self.group(gid)?.rec.authors.iter().filter(|a| a.key.0 == me).max_by_key(|a| a.joined) else {
            return Ok(Vec::new());
        };
        let mut ids = Vec::new();
        for seq in mine.cut + 1..=mine.last() {
            if let Some(record) = self.record_at(gid, me, mine.joined, seq)?
                && !Control::TYPES.contains(&type_of(&record.header.payload))
            {
                ids.push(record.id);
            }
        }
        Ok(ids)
    }

    /// Enqueues one `HeldInline` upload for `(gid, epoch, seq)` to the current epoch's carrier URLs under `mode`.
    pub(crate) fn enqueue_held_upload_with_mode(
        &mut self,
        gid: &[u8],
        epoch: u64,
        seq: u64,
        ciphertext: &[u8],
        mode: UploadMode,
    ) -> Result<()> {
        let ec = self.ensure_epoch_keys(gid)?;
        if ec.epoch != epoch {
            return Ok(());
        }
        let wire = sf::seal_v1(
            &ec.keys.tag,
            &ec.keys.outer_aead_key,
            &ec.keys.nonce_key,
            sf::SF_KIND_HELD_INLINE,
            ciphertext,
        )?;
        let upload = Upload {
            tag: ec.keys.tag,
            write_sk: ec.keys.write_sk.clone(),
            wire,
            carrier_urls: ec.carrier_urls,
        };
        let op = match mode {
            UploadMode::Queued => CarrierOp::UploadHeld { gid: gid.to_vec(), epoch, seq, upload },
            UploadMode::Terminal => CarrierOp::Upload { upload, then: UploadCompletion::Terminal },
        };
        self.carrier_out.push(op);
        Ok(())
    }

    /// Enqueues one serialized `HeldInline` upload for `(gid, epoch, seq)` to the current epoch's carrier URLs.
    pub(crate) fn enqueue_held_upload(&mut self, gid: &[u8], epoch: u64, seq: u64, ciphertext: &[u8]) -> Result<()> {
        self.enqueue_held_upload_with_mode(gid, epoch, seq, ciphertext, UploadMode::Queued)
    }

    /// Checks whether this session has any own un-cut message in `gid` with `unheld() == true` at the current epoch.
    pub(crate) fn has_unheld(&self, gid: &[u8]) -> Result<bool> {
        let g = self.group(gid)?;
        let me = self.me();
        let epoch = g.mls.epoch();
        let Some(mine) = g.current(me) else { return Ok(false) };
        for seq in mine.cut + 1..=mine.last() {
            if let Some(record) = self.record_at(gid, me, mine.joined, seq)?
                && record.sealing.as_ref().is_some_and(|(e, _)| *e == epoch)
                && self.unheld(gid, &record, &[])?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Enqueues serialized `seq`-ordered uploads for all own unheld items of `gid` at the current epoch.
    /// Returns whether at least one item was queued.
    pub(crate) fn enqueue_unheld_uploads(&mut self, gid: &[u8]) -> Result<bool> {
        let (me, epoch, mine) = {
            let g = self.group(gid)?;
            if !g.mls.active() {
                return Ok(false);
            }
            let me = self.me().to_vec();
            let Some(mine) = g.current(&me).cloned() else { return Ok(false) };
            (me, g.mls.epoch(), mine)
        };
        let mut to_upload = Vec::new();
        for seq in mine.cut + 1..=mine.last() {
            if let Some(record) = self.record_at(gid, &me, mine.joined, seq)?
                && let Some((sealed, ct)) = &record.sealing
                && *sealed == epoch
                && self.unheld(gid, &record, &[])?
            {
                to_upload.push((seq, ct.0.clone()));
            }
        }
        if to_upload.is_empty() {
            self.group_mut(gid)?.reupload.reset();
            return Ok(false);
        }
        for (seq, ct) in to_upload {
            self.enqueue_held_upload(gid, epoch, seq, &ct)?;
        }
        Ok(true)
    }
}

impl Inner {
    /// Sends a held payload in a step: seals it in the current epoch with this session's next seq (after resealing
    /// prior un-cut messages if needed), delivers it to this session, and enqueues its `HeldInline` S&F upload.
    pub(crate) fn send(&self, st: &mut State, gid: &[u8], payload: &Value, reply_to: Option<&[u8]>, pinned: Option<&[Bytes]>) -> Result<Bytes> {
        self.send_with_mode(st, gid, payload, reply_to, pinned, UploadMode::Queued)
    }

    /// Like [`Self::send`], emitting held uploads under `mode` (`UploadMode::Terminal` escapes `held_queues` and
    /// `group_tasks` so a terminal `Control::Leave` survives a same-step `ForgetGroup`).
    pub(crate) fn send_with_mode(
        &self,
        st: &mut State,
        gid: &[u8],
        payload: &Value,
        reply_to: Option<&[u8]>,
        pinned: Option<&[Bytes]>,
        mode: UploadMode,
    ) -> Result<Bytes> {
        self.reseal_with_mode(st, gid, mode)?;
        let now = st.tick();
        let me = st.me().to_vec();
        let g = st.group(gid)?;
        if let Some(pinned) = pinned {
            let members = g.mls.members();
            let unexpected: Vec<String> = members
                .iter()
                .filter(|m| m.key != me && !pinned.iter().any(|p| p.0 == m.key))
                .map(|m| crate::fp(&m.key))
                .collect();
            if !unexpected.is_empty() {
                return Err(SendError::Pinned(format!("unexpected members in group: {}", unexpected.join(", "))).into());
            }
            if !members.iter().any(|m| m.key != me && pinned.iter().any(|p| p.0 == m.key)) {
                return Err(SendError::Pinned("none of the pinned recipients are currently in the group".into()).into());
            }
        }
        let joined = g.mls.joined(&me).context("a member of its group")?;
        let seq = g.current(&me).context("its own membership")?.last() + 1;
        let kept = g.mls.cut().iter().find(|r| r.key.0 == me && r.joined == joined).context("its own cut")?;
        let prev = match seq {
            1 => None,
            _ if kept.seq == seq - 1 => Some((kept.id.clone(), kept.epoch)),
            _ => {
                let prev = st.record_at(gid, &me, joined, seq - 1)?.context("this session's previous message")?;
                Some((prev.id, prev.header.epoch))
            }
        };
        let reply_to = match reply_to {
            Some(id) => {
                let target = st.record(gid, id)?.filter(|record| record.delivered.is_some()).context("reply_to names no message delivered here")?;
                st.show(gid, &target)?;
                let h = target.header;
                Some(Ref { key: h.author, joined: h.joined, seq: h.seq, id: target.id, epoch: h.epoch })
            }
            None => None,
        };
        let control = Control::TYPES.contains(&type_of(payload));
        let mut deps = if control { Vec::new() } else { st.deps(gid)? };
        if let Some(r) = reply_to.as_ref().filter(|r| r.key.0 != me || r.joined != joined) {
            match deps.iter_mut().find(|d| d.key == r.key && d.joined == r.joined) {
                Some(d) if d.seq < r.seq => *d = r.clone(),
                Some(_) => {}
                None => deps.push(r.clone()),
            }
        }
        let header = Header {
            group: Bytes(gid.to_vec()),
            author: Bytes(me.clone()),
            joined,
            seq,
            epoch: st.group(gid)?.mls.epoch(),
            prev,
            deps,
            reply_to,
            payload: payload.clone(),
        };
        let plaintext = header.encode();
        let size = plaintext.len() + FRAMING;
        if size > MAX_MESSAGE {
            return Err(SendError::Size(format!("the message is {size} bytes, over the 16 MiB members take")).into());
        }
        let g = st.groups.get_mut(gid).unwrap();
        if !g.sending.take(plaintext.len(), 1.0, now) {
            return Err(SendError::Rate.into());
        }
        let ciphertext = g.mls.seal(&st.provider, &st.session, &plaintext)?;
        let epoch = g.mls.epoch();
        let sweep_gen = g.sweep_gen;
        let author = g.author_mut(&me, joined).unwrap();
        author.held.insert(seq);
        author.known = author.known.max(seq);
        author.servable.insert(seq);
        author.sealed.insert(seq, epoch);
        // Rule 3: send() NEVER sets g.summary_dirty.
        let id = Bytes(held::id(&plaintext).to_vec());
        let record = Record {
            id: id.clone(),
            header,
            plaintext: Some(Bytes(plaintext)),
            sealing: Some((epoch, Bytes(ciphertext.clone()))),
            opened: now,
            opened_sweep_gen: sweep_gen,
            released: false,
            delivered: None,
        };
        st.store(gid, &record)?;
        if !control {
            st.group_mut(gid)?.rec.frontier.clear();
        }
        st.present(gid)?;
        self.control(st, gid, &record.header)?;
        self.deliver(st, gid, record)?;
        st.enqueue_held_upload_with_mode(gid, epoch, seq, &ciphertext, mode)?;
        if st.has_unheld(gid)? {
            let g = st.group_mut(gid)?;
            if g.reupload.next_at().is_none() {
                g.reupload.arm_first_jittered(now, &REUPLOAD_BACKOFF_MS, now ^ seq);
            }
        }
        st.save(gid)?;
        Ok(id)
    }

    /// Seals this session's messages past its cut again in the current epoch, in ascending `seq` order, and queues
    /// serialized `UploadHeld` uploads once per epoch while at the head of its log.
    pub(crate) fn reseal(&self, st: &mut State, gid: &[u8]) -> Result<()> {
        self.reseal_with_mode(st, gid, UploadMode::Queued)
    }

    fn reseal_with_mode(&self, st: &mut State, gid: &[u8], mode: UploadMode) -> Result<()> {
        let (epoch, me, mine) = {
            let g = st.group(gid)?;
            let epoch = g.mls.epoch();
            if g.rec.resealed >= epoch || !st.at_head(gid) {
                return Ok(());
            }
            let me = st.me().to_vec();
            let Some(mine) = g.current(&me).cloned() else { return Ok(()) };
            (epoch, me, mine)
        };
        let now = st.tick();
        let mut items = Vec::new();
        for seq in mine.cut + 1..=mine.last() {
            let mut record = st.record_at(gid, &me, mine.joined, seq)?.context("this session's message past its cut")?;
            let plaintext = record.plaintext.clone().context("this session's plaintext past its cut")?;
            let g = st.groups.get_mut(gid).unwrap();
            let ciphertext = g.mls.seal(&st.provider, &st.session, &plaintext.0)?;
            g.author_mut(&me, mine.joined).unwrap().sealed.insert(seq, epoch);
            record.sealing = Some((epoch, Bytes(ciphertext.clone())));
            st.store(gid, &record)?;
            items.push((seq, ciphertext));
        }
        let g = st.group_mut(gid)?;
        g.rec.resealed = epoch;
        // Rule 3: reseal() NEVER sets g.summary_dirty.
        if !items.is_empty() {
            st.present(gid)?;
            for (seq, ct) in items {
                st.enqueue_held_upload_with_mode(gid, epoch, seq, &ct, mode)?;
            }
            if st.has_unheld(gid)? {
                st.group_mut(gid)?.reupload.arm_first_jittered(now, &REUPLOAD_BACKOFF_MS, now ^ epoch);
            }
        }
        st.save(gid)
    }
}
