//! Sending held messages over S&F carriers: publish once, accept cumulative any-epoch receipts (R1), reseal only the
//! R1-held cut tip (`reseal_tip`), and refresh R1-unheld records lazily via a paced cursor rotation (`<= 1 / 2 s`,
//! `<= 500 / epoch`). Every own `HeldInline` sealing uploaded onto `(gid, epoch)` is freshly produced in the same
//! `Step` that appends it to the `(gid, epoch)` FIFO (I1: FIFO order == MLS seal generation order).

use anyhow::{Context, Result};
use lmk_core::group::{self as core, FRAMING, MAX_CUT_STEP, MAX_MESSAGE};
use lmk_proto::Bytes;
use lmk_proto::group::{Control, type_of};
use lmk_proto::held::{self, Header, Ref};
use lmk_proto::peer::Summary;
use lmk_proto::sf;
use serde_json::Value;

use crate::carrier::peer::ensure_epoch_keys_in;
use crate::carrier::{
    CarrierOp, EpochCarrier, REFRESH_INTERVAL_MS, REFRESH_MAX_BYTES_PER_EPOCH, REFRESH_MAX_EPOCH_SEALS,
    REFRESH_MAX_PER_EPOCH, REUPLOAD_BACKOFF_MS, Upload, epoch_seed,
};
use crate::held::{Record, store_in};
use crate::{Inner, SendError, State, days, now, put, rec_key, reload_or_abort, resolve_savepoint};

/// Whether a held message upload enters the per-`(gid, epoch)` serialized FIFO (`Queued`) or runs as a
/// standalone node-scoped upload that survives `ForgetGroup` (`Terminal`, used for terminal `Control::Leave`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UploadMode {
    Queued,
    Terminal,
}

impl State {
    /// Verified persisted summaries from other current members (from any epoch, R1).
    pub(crate) fn peer_summaries(&self, gid: &[u8]) -> Result<Vec<&Summary>> {
        let g = self.group(gid)?;
        let me = self.me();
        Ok(g.summaries
            .values()
            .map(|h| &h.summary)
            .filter(|s| s.member.0 != me && g.mls.joined(&s.member.0) == Some(s.joined))
            .collect())
    }

    /// Other current members whose latest verified Summary confirms holding `(author_key, author_joined, seq)` in
    /// `Summary.held` (any epoch, R1) — or strictly in current-epoch `Summary.sealed` when `require_current_sealed`.
    fn holders_of_author_mode(
        &self,
        gid: &[u8],
        author_key: &[u8],
        author_joined: u64,
        seq: u64,
        require_current_sealed: bool,
    ) -> Result<Vec<Bytes>> {
        let epoch = self.group(gid)?.mls.epoch();
        let holds = |s: &&Summary| {
            let list = if require_current_sealed {
                if s.epoch != epoch {
                    return false;
                }
                &s.sealed
            } else {
                &s.held
            };
            list.iter()
                .any(|x| x.key.0 == author_key && x.joined == author_joined && x.seqs.contains(seq))
        };
        Ok(self.peer_summaries(gid)?.into_iter().filter(holds).map(|s| s.member.clone()).collect())
    }

    /// Other current members whose latest verified Summary confirms holding `(author_key, author_joined, seq)` in
    /// `Summary.held` (any epoch, R1).
    pub(crate) fn holders_of_author(&self, gid: &[u8], author_key: &[u8], author_joined: u64, seq: u64) -> Result<Vec<Bytes>> {
        self.holders_of_author_mode(gid, author_key, author_joined, seq, false)
    }

    /// Returns `true` iff at least one other current member's latest verified Summary confirms holding
    /// `(author_key, author_joined, seq)` in `Summary.held` (any epoch, R1).
    pub(crate) fn has_any_peer_held_receipt(
        &self,
        gid: &[u8],
        author_key: &[u8],
        author_joined: u64,
        seq: u64,
    ) -> Result<bool> {
        Ok(!self.holders_of_author(gid, author_key, author_joined, seq)?.is_empty())
    }

    /// Other current members whose latest verified Summary confirms holding this session's message `seq` (R1).
    #[allow(dead_code)]
    pub(crate) fn holders_of(&self, gid: &[u8], seq: u64) -> Result<Vec<Bytes>> {
        let me = self.me();
        let joined = self.group(gid)?.mls.joined(me).context("a member of its group")?;
        self.holders_of_author(gid, me, joined, seq)
    }

    /// 1B All-Members Cut Rule with R1 cumulative receipts: whether EVERY staying entitled member (other than
    /// `author_key`, active within `carry` days) holds `(author_key, author_joined, record.header.seq)` — meaning each
    /// such member is either `me` (who holds `record` locally) OR has a verified `Summary` from any epoch listing
    /// `(author_key, author_joined, seq)` in `Summary.held`.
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
        self.all_active_entitled_hold_mode(gid, author_key, author_joined, record, removing, false)
    }

    fn all_active_entitled_hold_mode(
        &self,
        gid: &[u8],
        author_key: &[u8],
        author_joined: u64,
        record: &Record,
        removing: &[u32],
        require_current_sealed: bool,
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

        let holders = self.holders_of_author_mode(
            gid,
            author_key,
            author_joined,
            record.header.seq,
            require_current_sealed,
        )?;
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
    /// under R1 (1B all-members cut rule).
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
            UploadMode::Terminal => CarrierOp::UploadTerminal { gid: gid.to_vec(), epoch, upload },
        };
        self.carrier_out.push(op);
        Ok(())
    }

    /// Checks whether this session has any own un-cut message in `gid` with plaintext still held and `unheld() == true`.
    pub(crate) fn has_unheld(&self, gid: &[u8]) -> Result<bool> {
        let g = self.group(gid)?;
        let me = self.me();
        let Some(mine) = g.current(me) else { return Ok(false) };
        for seq in mine.cut + 1..=mine.last() {
            if let Some(record) = self.record_at(gid, me, mine.joined, seq)?
                && record.plaintext.is_some()
                && self.unheld(gid, &record, &[])?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Atomically reseals ONE own record in the current epoch inside a SQLite savepoint, persists durable epoch seal
    /// and (when `is_refresh`) refresh budget/cursor counters, and pushes ONE `CarrierOp::UploadHeld` onto `(gid, epoch)`
    /// FIFO (obeying I1). Rule 3: NEVER sets `g.summary` dirty.
    fn reseal_one(&mut self, gid: &[u8], mut record: Record, is_refresh: bool) -> Result<bool> {
        let Some(plaintext) = record.plaintext.clone() else {
            return Ok(false);
        };
        let me = self.me().to_vec();
        let (joined, seq) = (record.header.joined, record.header.seq);
        let prev_sealed = self.group(gid)?.author(&me, joined).and_then(|a| a.sealed.get(&seq).copied());
        let prev_budget = {
            let r = &self.group(gid)?.rec;
            (r.refresh, r.refresh_epoch, r.refresh_count, r.refresh_bytes, r.epoch_seal_count)
        };

        let sp = self.provider.begin_savepoint()?;
        let sealed_res = (|| -> Result<(u64, EpochCarrier, bool, Vec<u8>)> {
            let g = self.groups.get_mut(gid).context("this session is not in that group")?;
            let epoch = g.mls.epoch();
            let ciphertext = g.mls.seal(&self.provider, &self.session, &plaintext.0)?;
            record.sealing = Some((epoch, Bytes(ciphertext.clone())));
            store_in(&self.provider, gid, &record)?;
            g.sync_epoch_budgets(&me);
            g.author_mut(&me, joined).context("its own membership")?.sealed.insert(seq, epoch);
            g.rec.epoch_seal_count = g.rec.epoch_seal_count.saturating_add(1);
            g.rec.refresh_bytes = g.rec.refresh_bytes.saturating_add(ciphertext.len() as u64);
            if is_refresh {
                g.rec.refresh = Some(seq);
                g.rec.refresh_count = g.rec.refresh_count.saturating_add(1);
            }
            put(&self.provider, &rec_key(gid), &g.rec)?;
            let (ec, scrubbed) = ensure_epoch_keys_in(&self.provider, &mut self.groups, &self.dir_carriers, gid)?;
            let wire = sf::seal_v1(
                &ec.keys.tag,
                &ec.keys.outer_aead_key,
                &ec.keys.nonce_key,
                sf::SF_KIND_HELD_INLINE,
                &ciphertext,
            )?;
            Ok((epoch, ec, scrubbed, wire))
        })();

        let (epoch, ec, scrubbed, wire) = match resolve_savepoint(sp, "resealing a held message", sealed_res) {
            Ok(tuple) => tuple,
            Err(err) => {
                reload_or_abort(
                    "reloading group state after reseal rollback",
                    (|| -> Result<()> {
                        let reloaded = core::Group::load(&self.provider, gid)?;
                        let g = self.group_mut(gid)?;
                        g.mls = reloaded;
                        if let Some(author) = g.author_mut(&me, joined) {
                            match prev_sealed {
                                Some(ep) => {
                                    author.sealed.insert(seq, ep);
                                }
                                None => {
                                    author.sealed.remove(&seq);
                                }
                            }
                        }
                        (
                            g.rec.refresh,
                            g.rec.refresh_epoch,
                            g.rec.refresh_count,
                            g.rec.refresh_bytes,
                            g.rec.epoch_seal_count,
                        ) = prev_budget;
                        self.load_epoch_keys(gid)?;
                        Ok(())
                    })(),
                );
                return Err(err);
            }
        };

        if scrubbed {
            self.scrub = true;
        }
        self.carrier_out.push(CarrierOp::UploadHeld {
            gid: gid.to_vec(),
            epoch,
            seq,
            upload: Upload {
                tag: ec.keys.tag,
                write_sk: ec.keys.write_sk.clone(),
                wire,
                carrier_urls: ec.carrier_urls,
            },
        });
        self.present(gid)?;
        self.save(gid)?;
        Ok(true)
    }

    /// If the highest contiguous R1-held own prefix above `mine.cut` ends at `tip_seq` and `tip_seq` is not already
    /// confirmed or uploaded in the current epoch, reseals ONLY `tip_seq` in the current epoch (idempotent).
    pub(crate) fn reseal_tip(&mut self, gid: &[u8]) -> Result<bool> {
        if !self.at_head(gid) {
            return Ok(false);
        }
        let resealed = self.reseal_tip_for(gid, &[])?;
        self.group_mut(gid)?.tip_dirty = false;
        Ok(resealed)
    }

    /// Like [`Self::reseal_tip`], accounting for members in `removing` (used right before `cut_for` in `commit_with`).
    pub(crate) fn reseal_tip_for(&mut self, gid: &[u8], removing: &[u32]) -> Result<bool> {
        let (epoch, me, mine, start_seq, cut_id) = {
            let g = self.group(gid)?;
            if !g.mls.active() {
                return Ok(false);
            }
            let me = self.me().to_vec();
            let Some(mine) = g.current(&me).cloned() else {
                return Ok(false);
            };
            let Some(cut_entry) = g.mls.cut().iter().find(|r| r.key.0 == me && r.joined == mine.joined) else {
                return Ok(false);
            };
            (g.mls.epoch(), me, mine, cut_entry.seq, cut_entry.id.clone())
        };
        let max_seq = mine.last().min(start_seq.saturating_add(MAX_CUT_STEP));
        let mut walk_seq = start_seq;
        let mut walk_id = cut_id;
        let mut tip: Option<Record> = None;
        while walk_seq < max_seq {
            let Some(record) = self.record_at(gid, &me, mine.joined, walk_seq + 1)? else {
                break;
            };
            let chained = record.header.prev.as_ref().map(|(id, _)| id) == (walk_seq > 0).then_some(&walk_id);
            if !chained || !self.all_active_entitled_hold(gid, &me, mine.joined, &record, removing)? {
                break;
            }
            walk_seq += 1;
            walk_id = record.id.clone();
            tip = Some(record);
        }
        let Some(tip_record) = tip else {
            return Ok(false);
        };
        if tip_record.plaintext.is_none() {
            return Ok(false);
        }
        let tip_seq = tip_record.header.seq;
        if tip_record.sealing.as_ref().is_some_and(|(e, _)| *e == epoch)
            && (self.group(gid)?.tip_uploaded == Some((epoch, tip_seq))
                || self.all_active_entitled_hold_mode(gid, &me, mine.joined, &tip_record, removing, true)?)
        {
            return Ok(false);
        }
        if removing.is_empty() {
            let est_ct_len = tip_record.plaintext.as_ref().map_or(0, |p| (p.0.len() + FRAMING) as u64);
            let g = self.group_mut(gid)?;
            g.sync_epoch_budgets(&me);
            if g.rec.epoch_seal_count >= REFRESH_MAX_EPOCH_SEALS
                || g.rec.refresh_bytes >= REFRESH_MAX_BYTES_PER_EPOCH
                || (g.rec.refresh_bytes > 0
                    && g.rec.refresh_bytes.saturating_add(est_ct_len) > REFRESH_MAX_BYTES_PER_EPOCH)
            {
                return Ok(false);
            }
        }
        let resealed = self.reseal_one(gid, tip_record, false)?;
        if resealed {
            self.group_mut(gid)?.tip_uploaded = Some((epoch, tip_seq));
        }
        Ok(resealed)
    }

    /// Starts a paced background refresh rotation over own R1-unheld records, freezing `refresh_end_seq` so
    /// continuous sends cannot starve pre-cursor records. Re-triggers while already active preserve 2 s spacing.
    pub(crate) fn start_refresh_rotation(&mut self, gid: &[u8], now_ms: u64) -> Result<bool> {
        self.start_refresh_rotation_from(gid, now_ms, None)
    }

    /// Starts (or re-aims when `priority_start` is `Some`) a paced background refresh rotation over own R1-unheld
    /// records. When `priority_start` is `Some(seq)`, the rotation begins at `seq` first (e.g. a fresh message stuck
    /// in a stale `<= epoch - 2` FIFO, or recent unsent messages after restart) before wrapping to earlier records.
    pub(crate) fn start_refresh_rotation_from(
        &mut self,
        gid: &[u8],
        now_ms: u64,
        priority_start: Option<u64>,
    ) -> Result<bool> {
        if !self.group(gid)?.mls.active() || !self.has_unheld(gid)? {
            return Ok(false);
        }
        let was_active = self.group(gid)?.refresh_active;
        if was_active && priority_start.is_none() {
            return Ok(true);
        }
        let me = self.me().to_vec();
        let g = self.group_mut(gid)?;
        let Some(mine) = g.current(&me) else {
            return Ok(false);
        };
        let (first, end_seq) = (mine.cut.saturating_add(1), mine.last());
        if first > end_seq {
            return Ok(false);
        }
        let (next_seq, stop_seq) = match priority_start {
            Some(seq) => {
                let target = seq.clamp(first, end_seq);
                (target, if target > first { target - 1 } else { end_seq })
            }
            None => match g.rec.refresh {
                Some(c) if c >= first && c < end_seq => (c.saturating_add(1), c),
                _ => (first, end_seq),
            },
        };
        g.refresh_active = true;
        g.refresh_next_at = if was_active { g.refresh_next_at.or(Some(now_ms)) } else { Some(now_ms) };
        g.refresh_next_seq = next_seq;
        g.refresh_stop_seq = Some(stop_seq);
        g.refresh_end_seq = end_seq;
        Ok(true)
    }

    /// Given `min_seq` from a delayed old-epoch (`<= current_epoch - 2`) FIFO pop, returns the lowest own un-cut
    /// record `>= min_seq` still sealed in `<= current_epoch - 2` with ZERO peer receipts yet (catching a delayed PUT
    /// that popped right before `E -> E+2` without ever matching peer-held backlog or healthy offline sends).
    pub(crate) fn min_unreceipted_stale_seq_from(
        &self,
        gid: &[u8],
        min_seq: u64,
        current_epoch: u64,
    ) -> Result<Option<u64>> {
        if current_epoch < 2 {
            return Ok(None);
        }
        let g = self.group(gid)?;
        if !g.mls.active() || g.mls.members().len() <= 1 {
            return Ok(None);
        }
        let me = self.me();
        let Some(mine) = g.current(me) else {
            return Ok(None);
        };
        let cutoff = current_epoch - 2;
        let (first, last) = (mine.cut.saturating_add(1).max(min_seq), mine.last());
        if first > last {
            return Ok(None);
        }
        for seq in first..=last {
            let Some(&sealed) = mine.sealed.get(&seq) else {
                continue;
            };
            if sealed > cutoff {
                continue;
            }
            let Some(rec) = self.record_at(gid, me, mine.joined, seq)? else {
                continue;
            };
            if rec.plaintext.is_some()
                && !self.has_any_peer_held_receipt(gid, me, mine.joined, seq)?
                && self.unheld(gid, &rec, &[])?
            {
                return Ok(Some(seq));
            }
        }
        Ok(None)
    }

    /// On startup, returns the lowest own un-cut unheld `seq` after `Rec.refresh` (or any un-cut unheld `seq` if no
    /// cursor is set) sealed in `epoch` (preferred) or `epoch - 1`, prioritizing records with zero peer receipts
    /// first within each epoch so crash-lost fresh sends recover ahead of already-peer-held rows.
    pub(crate) fn startup_refresh_start_seq(&self, gid: &[u8]) -> Result<Option<u64>> {
        let g = self.group(gid)?;
        if !g.mls.active() {
            return Ok(None);
        }
        let me = self.me();
        let Some(mine) = g.current(me) else {
            return Ok(None);
        };
        let (first, last) = (mine.cut.saturating_add(1), mine.last());
        if first > last {
            return Ok(None);
        }
        let scan_start = match g.rec.refresh {
            Some(c) if c >= last => return Ok(None),
            Some(c) if c >= first => c.saturating_add(1),
            _ => first,
        };
        let epoch = g.mls.epoch();
        let prev_epoch = epoch.checked_sub(1);
        let mut cur_any: Option<u64> = None;
        let mut prev_zero: Option<u64> = None;
        let mut prev_any: Option<u64> = None;
        for seq in scan_start..=last {
            let Some(&sealed) = mine.sealed.get(&seq) else {
                continue;
            };
            if sealed != epoch && Some(sealed) != prev_epoch {
                continue;
            }
            let Some(rec) = self.record_at(gid, me, mine.joined, seq)? else {
                continue;
            };
            if rec.plaintext.is_none() || !self.unheld(gid, &rec, &[])? {
                continue;
            }
            let zero_receipts = !self.has_any_peer_held_receipt(gid, me, mine.joined, seq)?;
            if sealed == epoch {
                if zero_receipts {
                    return Ok(Some(seq));
                }
                cur_any.get_or_insert(seq);
            } else if zero_receipts {
                prev_zero.get_or_insert(seq);
            } else {
                prev_any.get_or_insert(seq);
            }
        }
        Ok(cur_any.or(prev_zero).or(prev_any))
    }

    /// Executes at most one paced refresh sealing (`<= 1 / 2 s`, `<= 500 / epoch`, `<= 16 MiB / epoch`, total own
    /// seals `< 900 / epoch`) when the current-epoch FIFO is empty.
    pub(crate) fn step_refresh_rotation(&mut self, gid: &[u8], now_ms: u64, fifo_empty: bool) -> Result<bool> {
        let (me, mine, next_seq, stop_seq, end_seq) = {
            let g = self.group(gid)?;
            if !g.mls.active() || !self.at_head(gid) || !g.refresh_active || g.active_healthy_servers == 0 {
                return Ok(false);
            }
            let Some(due_at) = g.refresh_next_at else {
                return Ok(false);
            };
            if now_ms < due_at {
                return Ok(false);
            }
            if !fifo_empty {
                self.group_mut(gid)?.refresh_next_at = Some(now_ms.saturating_add(REFRESH_INTERVAL_MS));
                return Ok(false);
            }
            let me = self.me().to_vec();
            let g = self.group_mut(gid)?;
            g.sync_epoch_budgets(&me);
            if g.rec.refresh_count >= REFRESH_MAX_PER_EPOCH
                || g.rec.epoch_seal_count >= REFRESH_MAX_EPOCH_SEALS
                || g.rec.refresh_bytes >= REFRESH_MAX_BYTES_PER_EPOCH
            {
                g.refresh_next_at = None;
                return Ok(false);
            }
            let Some(mine) = g.current(&me).cloned() else {
                g.refresh_active = false;
                g.refresh_next_at = None;
                g.refresh_stop_seq = None;
                g.refresh_end_seq = 0;
                return Ok(false);
            };
            let end_seq = g.refresh_end_seq.min(mine.last());
            let stop = g.refresh_stop_seq.unwrap_or(end_seq);
            // Advance deadline BEFORE fallible storage/seal work so errors back off 2 s instead of spinning at 10 ms.
            g.refresh_next_at = Some(now_ms.saturating_add(REFRESH_INTERVAL_MS));
            (me, mine, g.refresh_next_seq, stop, end_seq)
        };

        let (first, last) = (mine.cut.saturating_add(1), end_seq);
        let mut found: Option<(Record, bool)> = None;
        if first <= last {
            let scan = |start: u64, end: u64, post_wrap: bool| -> Result<Option<(Record, bool)>> {
                for seq in start..=end {
                    if let Some(rec) = self.record_at(gid, &me, mine.joined, seq)?
                        && rec.plaintext.is_some()
                        && self.unheld(gid, &rec, &[])?
                    {
                        return Ok(Some((rec, post_wrap)));
                    }
                }
                Ok(None)
            };
            if next_seq > stop_seq {
                found = scan(next_seq.max(first), last, false)?;
                if found.is_none() && stop_seq >= first {
                    found = scan(first, stop_seq.min(last), true)?;
                }
            } else if stop_seq >= first {
                found = scan(next_seq.max(first), stop_seq.min(last), true)?;
            }
        }

        let Some((record, in_post_wrap)) = found else {
            self.finish_refresh_rotation(gid, now_ms)?;
            return Ok(false);
        };
        let est_ct_len = record.plaintext.as_ref().map_or(0, |p| (p.0.len() + FRAMING) as u64);
        let used_bytes = self.group(gid)?.rec.refresh_bytes;
        if used_bytes > 0 && used_bytes.saturating_add(est_ct_len) > REFRESH_MAX_BYTES_PER_EPOCH {
            self.group_mut(gid)?.refresh_next_at = None;
            return Ok(false);
        }

        let seq = record.header.seq;
        self.reseal_one(gid, record, true)?;

        let finished = (in_post_wrap && seq >= stop_seq.min(last)) || (!in_post_wrap && seq >= last && stop_seq < first);
        let g = self.group_mut(gid)?;
        if finished {
            self.finish_refresh_rotation(gid, now_ms)?;
        } else {
            g.refresh_next_seq = if !in_post_wrap && seq >= last { first } else { seq.saturating_add(1) };
            let paused = g.rec.refresh_count >= REFRESH_MAX_PER_EPOCH
                || g.rec.epoch_seal_count >= REFRESH_MAX_EPOCH_SEALS
                || g.rec.refresh_bytes >= REFRESH_MAX_BYTES_PER_EPOCH;
            g.refresh_next_at = if paused {
                None
            } else {
                Some(now_ms.saturating_add(REFRESH_INTERVAL_MS))
            };
        }
        Ok(true)
    }

    fn finish_refresh_rotation(&mut self, gid: &[u8], now_ms: u64) -> Result<()> {
        let still_unheld = self.has_unheld(gid)?;
        let g = self.group_mut(gid)?;
        g.refresh_active = false;
        g.refresh_next_at = None;
        g.refresh_stop_seq = None;
        g.refresh_end_seq = 0;
        if !still_unheld {
            g.reupload.reset();
        } else if g.reupload.next_at().is_none() {
            g.reupload.arm_first_jittered(now_ms, &REUPLOAD_BACKOFF_MS, now_ms ^ epoch_seed(gid));
        } else {
            g.reupload.advance_jittered(now_ms, &REUPLOAD_BACKOFF_MS, now_ms ^ epoch_seed(gid));
        }
        Ok(())
    }
}

impl Inner {
    /// Sends a held payload in a step: seals it in the current epoch with this session's next seq, delivers it to this
    /// session, and appends its `HeldInline` S&F upload to the `(gid, epoch)` FIFO (I1).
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
        g.sync_epoch_budgets(&me);
        g.rec.epoch_seal_count = g.rec.epoch_seal_count.saturating_add(1);
        g.tip_dirty = true;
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
        if st.group(gid)?.reupload.next_at().is_none() && st.has_unheld(gid)? {
            st.group_mut(gid)?.reupload.arm_first_jittered(now, &REUPLOAD_BACKOFF_MS, now ^ seq);
        }
        st.save(gid)?;
        Ok(id)
    }
}
