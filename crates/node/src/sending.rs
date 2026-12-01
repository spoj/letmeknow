//! Publish-once held-message sending backed by a SQLite-authoritative split durable outbox:
//! - `node/outbox_meta/<gid>/<epoch_be>/<seq_be>` -> [`OutboxMeta`] (lightweight metadata + precomputed Ed25519
//!   `(write_pk, put_sig)`, ZERO `write_sk` stored!).
//! - `node/outbox_wire/<gid>/<epoch_be>/<seq_be>` -> raw stepped-bucket wire bytes.
//! - Per-group cap (`256` items / `64 MiB` wire bytes), checked BEFORE sealing/consuming an MLS generation.
//! - Savepoint atomicity on `send()` with `(g.rec, g.sending)` snapshot + `g.mls` reload on rollback, deferring
//!   `events`/`carrier_out`/`work` until after `resolve_savepoint()` succeeds.
//! - Durable group-independent `node/terminal_outbox/<id>` transfer for terminal subgroup leave.

use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result};
use lmk_core::group::{self as core, FRAMING, MAX_MESSAGE};
use lmk_proto::Bytes;
use lmk_proto::group::{Control, type_of};
use lmk_proto::held::{self, Header, Ref};
use lmk_proto::sf;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::carrier::peer::ensure_epoch_keys_in;
use crate::carrier::{
    CarrierOp, outbox_meta_epoch_prefix, outbox_meta_key, outbox_meta_prefix, outbox_wire_key,
    outbox_wire_prefix, sig64, terminal_outbox_id, terminal_outbox_key, terminal_outbox_wire_key,
};
use crate::held::{
    MAX_AUTHOR_EPOCH_BYTES, MAX_AUTHOR_EPOCH_MSGS, Record, control_in_parts, deliver_in_parts, show_in, store_in,
};
use crate::{Event, Inner, SendError, State, Work, get, put, rec_key, reload_or_abort, resolve_savepoint};

/// Per-group durable outbox caps (non-control messages), checked BEFORE sealing / consuming an MLS generation.
pub(crate) const MAX_OUTBOX_ITEMS: usize = 256;
pub(crate) const MAX_OUTBOX_BYTES: usize = 64 << 20;
/// Extra headroom reserved above `MAX_OUTBOX_ITEMS` / `MAX_OUTBOX_BYTES` so controls (`Control::Leave`, `Control::Lost`)
/// still enqueue cleanly when chat outbox is at capacity.
const CONTROL_OUTBOX_HEADROOM_ITEMS: usize = 32;
const CONTROL_OUTBOX_HEADROOM_BYTES: usize = 1 << 20;

/// Sender self-rotation thresholds (triggers `Work::Duties` leaf key update before approaching `2,000` / `64 MiB`).
pub(crate) const SELF_ROTATE_EPOCH_SEQS: u64 = 1_500;
pub(crate) const SELF_ROTATE_EPOCH_BYTES: u64 = 48 << 20;
/// Slots reserved at the top of `MAX_AUTHOR_EPOCH_MSGS` (`2,000`) exclusively for controls (`Control::Leave`, `Control::Lost`).
const CONTROL_EPOCH_HEADROOM_SEQS: u64 = 32;

/// Persisted TTL for durable group-independent `node/terminal_outbox/*` entries (`15 min`).
pub(crate) const TERMINAL_OUTBOX_TTL_MS: u64 = 15 * 60 * 1000;

static TERMINAL_BATCH_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Lightweight metadata persisted at `node/outbox_meta/<gid>/<epoch_be>/<seq_be>` (NO `write_sk` stored).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct OutboxMeta {
    pub id: Bytes,
    pub seq: u64,
    pub epoch: u64,
    pub tag: [u8; 32],
    pub write_pk: [u8; 32],
    #[serde(with = "sig64")]
    pub put_sig: [u8; 64],
    pub carrier_url: String,
    pub what: String,
    pub created_at: u64,
    pub is_control: bool,
    pub wire_len: usize,
}

/// Durable group-independent entry persisted at `node/terminal_outbox/<id>` (raw wire at `node/terminal_outbox_wire/<id>`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct TerminalOutboxMeta {
    pub tag: [u8; 32],
    pub write_pk: [u8; 32],
    #[serde(with = "sig64")]
    pub put_sig: [u8; 64],
    pub carrier_url: String,
    pub expires_at: u64,
    pub is_leave: bool,
}

/// Precomputed wire envelope produced by `UploadMode::Terminal` for atomic transfer into `node/terminal_outbox/*`.
pub(crate) struct PreparedTerminalUpload {
    pub tag: [u8; 32],
    pub write_pk: [u8; 32],
    pub put_sig: [u8; 64],
    pub carrier_url: String,
    pub wire: Vec<u8>,
}

/// Whether a held message send writes to the group's durable `node/outbox_*` (`Queued`) or returns a prepared
/// envelope for atomic transfer into group-independent `node/terminal_outbox/*` (`Terminal`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UploadMode {
    Queued,
    Terminal,
}

impl State {
    /// Returns `true` iff SQLite has at least one pending `outbox_meta` row for `(gid, epoch)`.
    pub(crate) fn has_outbox_for_epoch(&self, gid: &[u8], epoch: u64) -> Result<bool> {
        Ok(!self.provider.list_prefix(&outbox_meta_epoch_prefix(gid, epoch))?.is_empty())
    }

    /// Returns distinct `carrier_url`s of pending `outbox_meta` rows for `(gid, epoch)`.
    pub(crate) fn outbox_urls_for_epoch(&self, gid: &[u8], epoch: u64) -> Result<Vec<String>> {
        let mut urls = Vec::new();
        for (_, val) in self.provider.list_prefix(&outbox_meta_epoch_prefix(gid, epoch))? {
            if let Ok(meta) = serde_json::from_slice::<OutboxMeta>(&val)
                && !urls.contains(&meta.carrier_url)
            {
                urls.push(meta.carrier_url);
            }
        }
        Ok(urls)
    }

    /// Snapshots non-control message IDs still pending in `node/outbox_meta/<gid>/*`, plus `failed_in_step`,
    /// deduplicated in order (for `Event::Removed { not_kept }`).
    pub(crate) fn not_kept(&self, gid: &[u8], failed_in_step: &[Bytes]) -> Result<Vec<Bytes>> {
        let mut ids: Vec<Bytes> = Vec::new();
        for (_, val) in self.provider.list_prefix(&outbox_meta_prefix(gid))? {
            if let Ok(meta) = serde_json::from_slice::<OutboxMeta>(&val)
                && !meta.is_control
                && !ids.contains(&meta.id)
            {
                ids.push(meta.id);
            }
        }
        for id in failed_in_step {
            if !ids.contains(id) {
                ids.push(id.clone());
            }
        }
        for ev in &self.events {
            if let Event::SendFailed { group, id, .. } = ev
                && group.0 == gid
                && !ids.contains(id)
            {
                ids.push(id.clone());
            }
        }
        Ok(ids)
    }

    /// Fails and removes one durable outbox row `(gid, epoch, seq)` under lock (idempotent: returns `Ok(None)` if the
    /// row was already retired or failed). Marks `record.send_failed = true`, emits `Event::SendFailed` once for
    /// non-control messages, and clears stale own `Control::Leave` entry so ordinary leave recovers in `current_epoch`.
    /// Returns `Ok(Some(id))` iff a non-control message failed in this call.
    pub(crate) fn fail_outbox_row(
        &mut self,
        gid: &[u8],
        epoch: u64,
        seq: u64,
        reason: &str,
    ) -> Result<Option<Bytes>> {
        let meta_k = outbox_meta_key(gid, epoch, seq);
        let Some(meta) = get::<OutboxMeta>(&self.provider, &meta_k)? else {
            return Ok(None);
        };
        self.provider.delete(&meta_k)?;
        self.provider.delete(&outbox_wire_key(gid, epoch, seq))?;
        self.scrub = true;

        if let Some(mut record) = self.record(gid, &meta.id.0)? {
            record.send_failed = true;
            self.store(gid, &record)?;
        }

        if meta.is_control {
            // If our own ordinary `Control::Leave` failed closed, clear the stale `leaves` entry so `duties` / retry
            // re-sends a fresh `Control::Leave` in `current_epoch`.
            if meta.what == "leave" {
                let me = self.me().to_vec();
                if let Some(g) = self.groups.get_mut(gid)
                    && let Some(joined) = g.mls.joined(&me)
                {
                    let before = g.rec.leaves.len();
                    g.rec.leaves.retain(|(by, at, s, _)| !(by.0 == me && *at == joined && *s == seq));
                    if g.rec.leaves.len() != before {
                        self.save(gid)?;
                    }
                }
            }
            return Ok(None);
        }

        self.events.push(Event::SendFailed {
            group: Bytes(gid.to_vec()),
            id: meta.id.clone(),
            reason: reason.to_owned(),
        });
        Ok(Some(meta.id))
    }

    /// Evicts every durable outbox row for `gid` whose `row.epoch + 1 < known_head_epoch` (past `PAST_EPOCHS = 1`),
    /// returning the IDs of any non-control messages failed in this call.
    pub(crate) fn evict_stale_outbox(&mut self, gid: &[u8]) -> Result<Vec<Bytes>> {
        let known_head = self.known_head_epoch(gid);
        if known_head < 2 {
            return Ok(Vec::new());
        }
        let stale: Vec<(u64, u64)> = self
            .provider
            .list_prefix(&outbox_meta_prefix(gid))?
            .into_iter()
            .filter_map(|(_, val)| serde_json::from_slice::<OutboxMeta>(&val).ok())
            .filter(|meta| meta.epoch.saturating_add(1) < known_head)
            .map(|meta| (meta.epoch, meta.seq))
            .collect();
        let mut failed_ids = Vec::new();
        for (epoch, seq) in stale {
            if let Some(id) = self.fail_outbox_row(gid, epoch, seq, "upload unconfirmed before epoch closed")? {
                failed_ids.push(id);
            }
        }
        Ok(failed_ids)
    }

    /// Atomically transfers all pending `node/outbox_meta/<gid>/*` + `node/outbox_wire/<gid>/*` rows (in ascending
    /// `(epoch, seq)` order) followed by `leave` into durable group-independent `node/terminal_outbox/*` with
    /// `expires_at = now + 15m`, deleting the group outbox rows inside the same `Step`.
    pub(crate) fn transfer_to_terminal_outbox(
        &mut self,
        gid: &[u8],
        leave: PreparedTerminalUpload,
    ) -> Result<()> {
        let now_ms = self.tick();
        let expires_at = now_ms.saturating_add(TERMINAL_OUTBOX_TTL_MS);
        let seq_tag = TERMINAL_BATCH_COUNTER.fetch_add(1, Ordering::Relaxed);
        let batch = (now_ms << 16) ^ seq_tag;
        let mut idx: u32 = 0;

        let rows = self.provider.list_prefix(&outbox_meta_prefix(gid))?;
        for (_, val) in rows {
            let Ok(meta) = serde_json::from_slice::<OutboxMeta>(&val) else { continue };
            let Some(wire) = self.provider.get(&outbox_wire_key(gid, meta.epoch, meta.seq))? else { continue };
            let id = terminal_outbox_id(batch, idx);
            idx = idx.saturating_add(1);
            let term_meta = TerminalOutboxMeta {
                tag: meta.tag,
                write_pk: meta.write_pk,
                put_sig: meta.put_sig,
                carrier_url: meta.carrier_url,
                expires_at,
                is_leave: false,
            };
            put(&self.provider, &terminal_outbox_key(&id), &term_meta)?;
            self.provider.put(&terminal_outbox_wire_key(&id), &wire)?;
        }

        let leave_id = terminal_outbox_id(batch, idx);
        let leave_meta = TerminalOutboxMeta {
            tag: leave.tag,
            write_pk: leave.write_pk,
            put_sig: leave.put_sig,
            carrier_url: leave.carrier_url,
            expires_at,
            is_leave: true,
        };
        put(&self.provider, &terminal_outbox_key(&leave_id), &leave_meta)?;
        self.provider.put(&terminal_outbox_wire_key(&leave_id), &leave.wire)?;

        self.provider.delete_prefix(&outbox_meta_prefix(gid))?;
        self.provider.delete_prefix(&outbox_wire_prefix(gid))?;
        self.scrub = true;
        Ok(())
    }
}

impl Inner {
    /// Sends a held payload in a savepoint-atomic step: seals it publish-once in the current epoch, stores its
    /// `Record` and split durable outbox (`outbox_meta` + `outbox_wire`), delivers it locally, and starts/wakes the
    /// `(gid, carrier_url)` outbox worker only after the savepoint commits.
    pub(crate) fn send(
        &self,
        st: &mut State,
        gid: &[u8],
        payload: &Value,
        reply_to: Option<&[u8]>,
        pinned: Option<&[Bytes]>,
    ) -> Result<Bytes> {
        let (id, _) = self.send_with_mode(st, gid, payload, reply_to, pinned, UploadMode::Queued)?;
        Ok(id)
    }

    /// Like [`Self::send`]; under `UploadMode::Terminal`, returns `Some(PreparedTerminalUpload)` instead of writing to
    /// `node/outbox_*`, so the caller can atomically transfer pending outbox rows + `Control::Leave` into
    /// `node/terminal_outbox/*` before `gone()`.
    pub(crate) fn send_with_mode(
        &self,
        st: &mut State,
        gid: &[u8],
        payload: &Value,
        reply_to: Option<&[u8]>,
        pinned: Option<&[Bytes]>,
        mode: UploadMode,
    ) -> Result<(Bytes, Option<PreparedTerminalUpload>)> {
        let now = st.tick();
        let me = st.me().to_vec();
        let control = Control::TYPES.contains(&type_of(payload));

        // 1. Validate pinned recipients and compute header fields BEFORE mutating any state or consuming MLS generations.
        let (joined, epoch, seq, epoch_seq, prior_epoch, prev_epoch_bytes, prev) = {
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
            let epoch = g.mls.epoch();
            let (seq, prev) = match &g.rec.own_last {
                Some((last_seq, last_id, last_ep)) => (last_seq.saturating_add(1), Some((last_id.clone(), *last_ep))),
                None => (1, None),
            };
            let (epoch_seq, prior_epoch, prev_epoch_bytes) =
                if g.rec.own_epoch_state.0 == epoch && g.rec.own_epoch_state.1 > 0 {
                    (g.rec.own_epoch_state.1 + 1, g.rec.own_epoch_state.2, g.rec.own_epoch_state.3)
                } else {
                    (1, g.rec.own_last.as_ref().map_or(0, |(_, _, ep)| *ep), 0)
                };
            (joined, epoch, seq, epoch_seq, prior_epoch, prev_epoch_bytes, prev)
        };

        // Look up `reply_to` target read-only first so invalid reply_to fails before any mutation.
        let reply_target = match reply_to {
            Some(id) => {
                let target = st
                    .record(gid, id)?
                    .filter(|record| record.delivered.is_some())
                    .context("reply_to names no message delivered here")?;
                Some(target)
            }
            None => None,
        };
        let reply_ref = reply_target.as_ref().map(|target| {
            let h = &target.header;
            Ref { key: h.author.clone(), joined: h.joined, seq: h.seq, id: target.id.clone(), epoch: h.epoch }
        });

        let mut deps = if control { Vec::new() } else { st.deps(gid)? };
        if let Some(r) = reply_ref.as_ref().filter(|r| r.key.0 != me || r.joined != joined) {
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
            epoch_seq,
            prior_epoch,
            epoch,
            prev,
            deps,
            reply_to: reply_ref,
            payload: payload.clone(),
        };
        let plaintext = header.encode();
        let size = plaintext.len() + FRAMING;
        if size > MAX_MESSAGE {
            return Err(SendError::Size(format!("the message is {size} bytes, over the 16 MiB members take")).into());
        }

        // Enforce sender per-epoch quota headroom BEFORE sealing: reserve +32 slots for controls (`Leave`, `Lost`).
        let est_epoch_bytes = prev_epoch_bytes.saturating_add(size as u64);
        let max_seqs = if control {
            u64::from(MAX_AUTHOR_EPOCH_MSGS)
        } else {
            u64::from(MAX_AUTHOR_EPOCH_MSGS).saturating_sub(CONTROL_EPOCH_HEADROOM_SEQS)
        };
        if epoch_seq > max_seqs || (!control && est_epoch_bytes > MAX_AUTHOR_EPOCH_BYTES as u64) {
            self.work.send(Work::Duties(gid.to_vec())).ok();
            return Err(SendError::Rate.into());
        }

        // Check per-group durable outbox cap (`256` items / `64 MiB` wire bytes) BEFORE sealing / consuming MLS gen.
        if mode == UploadMode::Queued {
            let (max_items, max_bytes) = if control {
                (MAX_OUTBOX_ITEMS + CONTROL_OUTBOX_HEADROOM_ITEMS, MAX_OUTBOX_BYTES + CONTROL_OUTBOX_HEADROOM_BYTES)
            } else {
                (MAX_OUTBOX_ITEMS, MAX_OUTBOX_BYTES)
            };
            let rows = st.provider.list_prefix(&outbox_meta_prefix(gid))?;
            let mut count = 0usize;
            let mut total_bytes = 0usize;
            for (_, val) in &rows {
                if let Ok(meta) = serde_json::from_slice::<OutboxMeta>(val) {
                    count += 1;
                    total_bytes = total_bytes.saturating_add(meta.wire_len);
                }
            }
            let est_wire = sf::canonical_bucket(size + 64).unwrap_or(size);
            if count >= max_items || total_bytes.saturating_add(est_wire) > max_bytes {
                return Err(SendError::OutboxFull(format!(
                    "group outbox cap reached ({count} items, {total_bytes} bytes)"
                ))
                .into());
            }
        }

        // 2. Snapshot `(g.rec, g.sending)` and output queue lengths BEFORE taking rate bucket or entering savepoint.
        let saved_rec = st.group(gid)?.rec.clone();
        let saved_sending = st.group(gid)?.sending.clone();
        let saved_events_len = st.events.len();
        let saved_carrier_out_len = st.carrier_out.len();

        if !st.group_mut(gid)?.sending.take(plaintext.len(), 1.0, now) {
            return Err(SendError::Rate.into());
        }

        // 3. Savepoint-atomic seal + Record + outbox_meta/outbox_wire + own_last/own_epoch_state + Rec save.
        let id = Bytes(held::id(&plaintext).to_vec());
        let what = type_of(payload).to_owned();
        let savepoint_res = {
            let State { provider, session, groups, events, .. } = st;
            let sp = provider.begin_savepoint()?;
            let body_res = (|| -> Result<(String, Option<PreparedTerminalUpload>, bool, bool, bool)> {
                if let Some(target) = &reply_target {
                    let g = groups.get_mut(gid).context("this session is not in that group")?;
                    show_in(provider, &me, g, gid, target)?;
                }
                let (ciphertext, new_epoch_bytes) = {
                    let g = groups.get_mut(gid).context("this session is not in that group")?;
                    let ciphertext = g.mls.seal(provider, session, &plaintext)?;
                    let new_epoch_bytes = prev_epoch_bytes.saturating_add(ciphertext.len() as u64);
                    (ciphertext, new_epoch_bytes)
                };
                let (ec, scrubbed) = ensure_epoch_keys_in(provider, groups, gid)?;
                let wire = sf::seal_v1(
                    &ec.keys.tag,
                    &ec.keys.outer_aead_key,
                    &ec.keys.nonce_key,
                    sf::SF_KIND_HELD_INLINE,
                    &ciphertext,
                )?;
                let (write_pk, put_sig) = sf::put_signature_bytes(&ec.keys.write_sk, &ec.keys.tag, &wire);
                let wire_len = wire.len();
                let carrier_url = ec.carrier_url.clone();

                let g = groups.get_mut(gid).context("this session is not in that group")?;
                {
                    let author = g.author_mut(&me, joined).context("its own membership")?;
                    let base_seq = seq - epoch_seq;
                    author.epoch_bases.entry(epoch).or_insert((base_seq, prior_epoch));
                    author.epoch_opened.entry(epoch).or_default().insert(epoch_seq);
                    author.held.insert(seq);
                    author.known = author.known.max(seq);
                    g.rec.own_last = Some((seq, id.clone(), epoch));
                    g.rec.own_epoch_state = (epoch, epoch_seq, prior_epoch, new_epoch_bytes);
                    if !control {
                        g.rec.frontier.clear();
                    }
                }

                let record = Record {
                    id: id.clone(),
                    header,
                    opened: now,
                    released: false,
                    send_failed: false,
                    delivered: None,
                };
                store_in(provider, gid, &record)?;
                let control_duties = control_in_parts(provider, &me, g, events, gid, &record.header)?;
                let deliver_duties = deliver_in_parts(provider, &me, g, events, now, gid, record)?;

                let prepared_terminal = match mode {
                    UploadMode::Queued => {
                        let meta = OutboxMeta {
                            id: id.clone(),
                            seq,
                            epoch,
                            tag: ec.keys.tag,
                            write_pk,
                            put_sig,
                            carrier_url: carrier_url.clone(),
                            what,
                            created_at: now,
                            is_control: control,
                            wire_len,
                        };
                        put(provider, &outbox_meta_key(gid, epoch, seq), &meta)?;
                        provider.put(&outbox_wire_key(gid, epoch, seq), &wire)?;
                        None
                    }
                    UploadMode::Terminal => Some(PreparedTerminalUpload {
                        tag: ec.keys.tag,
                        write_pk,
                        put_sig,
                        carrier_url: carrier_url.clone(),
                        wire,
                    }),
                };

                put(provider, &rec_key(gid), &g.rec)?;
                let needs_rotate =
                    epoch_seq >= SELF_ROTATE_EPOCH_SEQS || new_epoch_bytes >= SELF_ROTATE_EPOCH_BYTES;
                Ok((carrier_url, prepared_terminal, scrubbed, control_duties || deliver_duties, needs_rotate))
            })();
            resolve_savepoint(sp, "sending a held message", body_res)
        };

        let (carrier_url, prepared_terminal, scrubbed, wake_duties, needs_rotate) = match savepoint_res {
                Ok(tuple) => tuple,
                Err(err) => {
                    st.events.truncate(saved_events_len);
                    st.carrier_out.truncate(saved_carrier_out_len);
                    reload_or_abort(
                        "reloading group state after send rollback",
                        (|| -> Result<()> {
                            let reloaded = core::Group::load(&st.provider, gid)?;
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

        // 4. Deferred side effects emitted ONLY AFTER savepoint release succeeds.
        if scrubbed {
            st.scrub = true;
        }
        if mode == UploadMode::Queued {
            st.carrier_out.push(CarrierOp::EnsureOutboxWorker {
                gid: gid.to_vec(),
                carrier_url,
            });
        }
        if wake_duties || needs_rotate {
            self.work.send(Work::Duties(gid.to_vec())).ok();
        }
        Ok((id, prepared_terminal))
    }
}
