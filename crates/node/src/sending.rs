//! Publish-once held-message sending backed by a SQLite-authoritative split durable outbox:
//! - `node/outbox_meta/<gid>/<epoch_be>/<seq_be>` -> [`OutboxMeta`] (lightweight metadata + precomputed Ed25519
//!   `(write_pk, put_sig)`, ZERO `write_sk` stored!).
//! - `node/outbox_wire/<gid>/<epoch_be>/<seq_be>` -> raw stepped-bucket wire bytes.
//! - Per-group cap (`256` items / `64 MiB` wire bytes), checked BEFORE sealing/consuming an MLS generation.
//! - Savepoint atomicity on `send()` with `(g.rec, g.sending)` snapshot + `g.mls` reload on rollback, deferring
//!   `events`/`carrier_out`/`work` until after `resolve_savepoint()` succeeds.
//! - Durable group-independent `node/terminal_outbox/<id>` transfer for terminal subgroup leave.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result};
use lmk_core::group::{self as core, FRAMING, MAX_MESSAGE};
use lmk_core::provider::SqliteProvider;
use lmk_proto::Bytes;
use lmk_proto::group::{Control, type_of};
use lmk_proto::held::{self, Header, Ref};
use lmk_proto::sf;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::carrier::peer::ensure_epoch_keys_in;
use crate::carrier::{
    CarrierOp, notify_key, notify_msg_prefix, notify_seq_key, outbox_meta_epoch_prefix,
    outbox_meta_key, outbox_meta_prefix, outbox_wire_key, outbox_wire_prefix, send_failed_key,
    send_failed_prefix, sig64, terminal_outbox_id, terminal_outbox_key, terminal_outbox_wire_key,
};
use crate::held::{
    CONTROL_EPOCH_HEADROOM_BYTES, CONTROL_EPOCH_HEADROOM_SEQS, MAX_AUTHOR_EPOCH_BYTES,
    MAX_AUTHOR_EPOCH_MSGS, Record, control_on_open_in_parts, deliver_in_parts, show_in, store_in,
};
use crate::{Event, G, Inner, Leave, Member, SendError, State, Work, get, put, rec_key, reload_or_abort, resolve_savepoint};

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

/// Persisted TTL for durable group-independent `node/terminal_outbox/*` entries (`15 min`).
pub(crate) const TERMINAL_OUTBOX_TTL_MS: u64 = 15 * 60 * 1000;
/// Reserved tail window (`5 min`) before `expires_at` during which terminal `Control::Leave` rows take priority over
/// non-leave predecessors in the same batch.
pub(crate) const TERMINAL_LEAVE_RESERVE_MS: u64 = 5 * 60 * 1000;

static TERMINAL_BATCH_COUNTER: AtomicU64 = AtomicU64::new(1);

#[cfg(test)]
thread_local! {
    static FAIL_NEXT_SEND_SAVEPOINT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Group-scoped failed non-control chat record persisted at `node/send_failed/<gid>/<id>` until `H` expiry or
/// `forget()` so `Event::Removed { not_kept }` still reports failed messages across restarts even after their
/// durable `node/notify/*` notification has been acknowledged.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct PersistedSendFailed {
    pub group: Bytes,
    pub id: Bytes,
    pub reason: String,
    pub at: u64,
}

/// Durable group-independent notification persisted at `node/notify/<event_id_be>` inside the SAME SQLite savepoint
/// as `forget()` (for `Removed`) or `fail_outbox_row()` (for `SendFailed`). Survives `forget()` and crash/restart
/// until the consumer durably persists it and calls `Node::ack_notification(event_id)` (Astra H10 / M2).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub(crate) enum PersistedNotification {
    SendFailed {
        event_id: u64,
        group: Bytes,
        id: Bytes,
        reason: String,
    },
    Removed {
        event_id: u64,
        group: Bytes,
        by: Option<Member>,
        not_kept: Vec<Bytes>,
        leave: Option<Leave>,
        parent: Option<Bytes>,
        /// Legacy inline final messages from older databases; new writes leave this empty and store
        /// each message individually at `node/notify_msg/<event_id_be>/<idx_be>`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        final_messages: Vec<crate::Message>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        final_reply_to_me: Vec<Bytes>,
    },
}

impl PersistedNotification {
    pub(crate) fn event_id(&self) -> u64 {
        match self {
            PersistedNotification::SendFailed { event_id, .. }
            | PersistedNotification::Removed { event_id, .. } => *event_id,
        }
    }

    pub(crate) fn into_event(self, provider: &SqliteProvider) -> Result<Event> {
        match self {
            PersistedNotification::SendFailed { event_id, group, id, reason } => {
                Ok(Event::SendFailed { event_id, group, id, reason })
            }
            PersistedNotification::Removed {
                event_id,
                group,
                by,
                not_kept,
                leave,
                parent,
                mut final_messages,
                final_reply_to_me,
            } => {
                load_notify_messages(provider, event_id, &mut final_messages)?;
                Ok(Event::Removed {
                    event_id,
                    group,
                    by,
                    not_kept,
                    leave,
                    parent,
                    final_messages,
                    final_reply_to_me,
                })
            }
        }
    }
}

/// Streams per-row persisted final messages (`node/notify_msg/<event_id_be>/*`) in delivery order without first
/// collecting all serialized SQLite rows into a separate buffer (Astra R10 M1).
pub(crate) fn load_notify_messages(
    provider: &SqliteProvider,
    event_id: u64,
    out: &mut Vec<crate::Message>,
) -> Result<()> {
    provider.for_each_prefix(&notify_msg_prefix(event_id), |_, val| {
        out.push(serde_json::from_slice(&val).context("decoding persisted final notification message")?);
        Ok(())
    })
}

/// Allocates and persists the next monotonic notification `event_id` (`>= 1`) inside the caller's active SQLite
/// savepoint so both per-message `node/notify_msg/<event_id_be>/*` rows and `node/notify/<event_id_be>` share it.
pub(crate) fn alloc_notify_id_in(provider: &SqliteProvider) -> Result<u64> {
    let next = get::<u64>(provider, notify_seq_key())?.unwrap_or(0).saturating_add(1).max(1);
    put(provider, notify_seq_key(), &next)?;
    Ok(next)
}

/// Allocates the next monotonic `event_id` (`>= 1`) and writes `node/notify/<event_id_be>` inside the caller's
/// active SQLite savepoint so notification persistence is strictly atomic with `forget()` or `fail_outbox_row()`.
pub(crate) fn persist_notification_in(
    provider: &SqliteProvider,
    make: impl FnOnce(u64) -> PersistedNotification,
) -> Result<u64> {
    let next = alloc_notify_id_in(provider)?;
    let notification = make(next);
    put(provider, &notify_key(next), &notification)?;
    Ok(next)
}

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
    #[serde(default)]
    pub batch: u64,
    #[serde(default)]
    pub attempt: u32,
    #[serde(default)]
    pub next_attempt_at: u64,
    #[serde(default)]
    pub leave_reserve_at: u64,
}

/// Precomputed wire envelope produced by `send_terminal_in` for atomic transfer into `node/terminal_outbox/*`.
pub(crate) struct PreparedTerminalUpload {
    pub tag: [u8; 32],
    pub write_pk: [u8; 32],
    pub put_sig: [u8; 64],
    pub carrier_url: String,
    pub wire: Vec<u8>,
}

impl State {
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

    /// Snapshots non-control message IDs still pending in `node/outbox_meta/<gid>/*`, durably persisted in
    /// `node/send_failed/<gid>/*`, or queued as `Event::SendFailed` in the current step, deduplicated in order
    /// (for `Event::Removed { not_kept }`).
    pub(crate) fn not_kept(&self, gid: &[u8]) -> Result<Vec<Bytes>> {
        let mut ids: Vec<Bytes> = Vec::new();
        for (_, val) in self.provider.list_prefix(&outbox_meta_prefix(gid))? {
            if let Ok(meta) = serde_json::from_slice::<OutboxMeta>(&val)
                && !meta.is_control
                && !ids.contains(&meta.id)
            {
                ids.push(meta.id);
            }
        }
        for (_, val) in self.provider.list_prefix(&send_failed_prefix(gid))? {
            if let Ok(sf) = serde_json::from_slice::<PersistedSendFailed>(&val)
                && !ids.contains(&sf.id)
            {
                ids.push(sf.id);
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

    /// Atomically retires an uploaded outbox row `(gid, epoch, seq)` inside ONE checked SQLite savepoint after
    /// verifying stored `OutboxMeta.id == expected_id`. Returns `Ok(true)` iff the matching row was retired.
    pub(crate) fn retire_outbox_row_ok(
        &mut self,
        gid: &[u8],
        epoch: u64,
        seq: u64,
        expected_id: &Bytes,
    ) -> Result<bool> {
        let meta_k = outbox_meta_key(gid, epoch, seq);
        let wire_k = outbox_wire_key(gid, epoch, seq);
        let sp = self.provider.begin_savepoint()?;
        let res = (|| -> Result<bool> {
            let Some(meta) = get::<OutboxMeta>(&self.provider, &meta_k)? else {
                return Ok(false);
            };
            if meta.id != *expected_id {
                return Ok(false);
            }
            self.provider.delete(&meta_k)?;
            self.provider.delete(&wire_k)?;
            Ok(true)
        })();
        let retired = resolve_savepoint(sp, "retiring outbox row", res)?;
        if retired {
            self.pre_startup_outbox.remove(&(gid.to_vec(), epoch, seq));
            self.scrub = true;
        }
        Ok(retired)
    }

    /// Fails and removes one durable outbox row `(gid, epoch, seq)` inside ONE checked SQLite savepoint (idempotent:
    /// returns `Ok((None, false))` if the row was already retired or its `id` does not match `expected_id`). Marks
    /// `record.send_failed = true`, persists `node/send_failed/<gid>/<id>` and emits `Event::SendFailed` for
    /// non-control messages, and clears stale own `Control::Leave` entry so ordinary leave recovers in `current_epoch`.
    /// Returns `Ok((failed_non_control_id, wake_duties_for_leave))`.
    pub(crate) fn fail_outbox_row(
        &mut self,
        gid: &[u8],
        epoch: u64,
        seq: u64,
        expected_id: Option<&Bytes>,
        reason: &str,
    ) -> Result<(Option<Bytes>, bool)> {
        let wall_now = crate::now();
        let meta_k = outbox_meta_key(gid, epoch, seq);
        let wire_k = outbox_wire_key(gid, epoch, seq);
        let me = self.me().to_vec();
        let saved_leaves = self.groups.get(gid).map(|g| g.rec.leaves.clone());

        let sp_res = {
            let State { provider, groups, .. } = self;
            let sp = provider.begin_savepoint()?;
            let body = (|| -> Result<Option<(OutboxMeta, bool, Option<u64>)>> {
                let Some(meta) = get::<OutboxMeta>(provider, &meta_k)? else {
                    return Ok(None);
                };
                if expected_id.is_some_and(|exp| meta.id != *exp) {
                    return Ok(None);
                }
                provider.delete(&meta_k)?;
                provider.delete(&wire_k)?;

                if let Some(mut record) = get::<Record>(provider, &crate::held::record_key(gid, &meta.id.0))? {
                    record.send_failed = true;
                    store_in(provider, gid, &record)?;
                }

                let mut wake_duties = false;
                let mut event_id = None;
                if meta.is_control {
                    if meta.what == "leave"
                        && let Some(g) = groups.get_mut(gid)
                        && let Some(joined) = g.mls.joined(&me)
                    {
                        let before = g.rec.leaves.len();
                        g.rec.leaves.retain(|(by, at, s, _)| !(by.0 == me && *at == joined && *s == seq));
                        if g.rec.leaves.len() != before {
                            put(provider, &rec_key(gid), &g.rec)?;
                        }
                        if g.rec.leaving && g.mls.members().len() > 1 {
                            wake_duties = true;
                        }
                    }
                } else {
                    let persisted = PersistedSendFailed {
                        group: Bytes(gid.to_vec()),
                        id: meta.id.clone(),
                        reason: reason.to_owned(),
                        at: wall_now,
                    };
                    put(provider, &send_failed_key(gid, &meta.id.0), &persisted)?;
                    let eid = persist_notification_in(provider, |event_id| PersistedNotification::SendFailed {
                        event_id,
                        group: Bytes(gid.to_vec()),
                        id: meta.id.clone(),
                        reason: reason.to_owned(),
                    })?;
                    event_id = Some(eid);
                }
                Ok(Some((meta, wake_duties, event_id)))
            })();
            resolve_savepoint(sp, "failing outbox row", body)
        };

        let Some((meta, wake_duties, event_id)) = (match sp_res {
            Ok(v) => v,
            Err(err) => {
                if let Some(leaves) = saved_leaves
                    && let Some(g) = self.groups.get_mut(gid)
                {
                    g.rec.leaves = leaves;
                }
                return Err(err);
            }
        }) else {
            return Ok((None, false));
        };

        self.pre_startup_outbox.remove(&(gid.to_vec(), epoch, seq));
        self.scrub = true;
        if meta.is_control {
            return Ok((None, wake_duties));
        }
        self.events.push(Event::SendFailed {
            event_id: event_id.expect("non-control SendFailed allocates event_id"),
            group: Bytes(gid.to_vec()),
            id: meta.id.clone(),
            reason: reason.to_owned(),
        });
        Ok((Some(meta.id), wake_duties))
    }

    /// Evicts every durable outbox row for `gid` whose `row.epoch + 1 < applied_epoch` (strictly against the
    /// applied MLS epoch, never unjudged log entries). Returns `Ok(true)` iff own `Control::Leave` was cleared while
    /// `g.rec.leaving`, signalling caller to wake `Work::Duties(gid)`.
    pub(crate) fn evict_stale_outbox(&mut self, gid: &[u8]) -> Result<bool> {
        let applied_epoch = match self.groups.get(gid) {
            Some(g) => g.mls.epoch(),
            None => return Ok(false),
        };
        if applied_epoch < 2 {
            return Ok(false);
        }
        let stale: Vec<(u64, u64, Bytes)> = self
            .provider
            .list_prefix(&outbox_meta_prefix(gid))?
            .into_iter()
            .filter_map(|(_, val)| serde_json::from_slice::<OutboxMeta>(&val).ok())
            .filter(|meta| meta.epoch.saturating_add(1) < applied_epoch)
            .map(|meta| (meta.epoch, meta.seq, meta.id))
            .collect();
        let mut wake_duties = false;
        for (epoch, seq, id) in stale {
            let (_, wake) =
                self.fail_outbox_row(gid, epoch, seq, Some(&id), "upload unconfirmed before epoch closed")?;
            wake_duties |= wake;
        }
        Ok(wake_duties)
    }
}

/// Transfers all pending `node/outbox_meta/<gid>/*` + `node/outbox_wire/<gid>/*` rows (in ascending `(epoch, seq)`
/// order) followed by an optional terminal `leave` into durable group-independent `node/terminal_outbox/*` with
/// `expires_at = now + 15m` and `leave_reserve_at = expires_at - 5m`, deleting the group outbox rows inside the
/// caller's outer savepoint. Returns `Ok(true)` iff at least one terminal outbox row was persisted.
pub(crate) fn transfer_to_terminal_outbox_in(
    provider: &SqliteProvider,
    now_ms: u64,
    gid: &[u8],
    leave: Option<PreparedTerminalUpload>,
) -> Result<bool> {
    let expires_at = now_ms.saturating_add(TERMINAL_OUTBOX_TTL_MS);
    let leave_reserve_at = expires_at.saturating_sub(TERMINAL_LEAVE_RESERVE_MS);
    let seq_tag = TERMINAL_BATCH_COUNTER.fetch_add(1, Ordering::Relaxed);
    let batch = (now_ms << 16) ^ seq_tag;
    let mut idx: u32 = 0;

    let rows = provider.list_prefix(&outbox_meta_prefix(gid))?;
    for (_, val) in rows {
        let Ok(meta) = serde_json::from_slice::<OutboxMeta>(&val) else { continue };
        let Some(wire) = provider.get(&outbox_wire_key(gid, meta.epoch, meta.seq))? else { continue };
        let id = terminal_outbox_id(batch, idx);
        idx = idx.saturating_add(1);
        let term_meta = TerminalOutboxMeta {
            tag: meta.tag,
            write_pk: meta.write_pk,
            put_sig: meta.put_sig,
            carrier_url: meta.carrier_url,
            expires_at,
            is_leave: false,
            batch,
            attempt: 0,
            next_attempt_at: 0,
            leave_reserve_at,
        };
        put(provider, &terminal_outbox_key(&id), &term_meta)?;
        provider.put(&terminal_outbox_wire_key(&id), &wire)?;
    }

    let wrote_leave = if let Some(leave) = leave {
        let leave_id = terminal_outbox_id(batch, idx);
        let leave_meta = TerminalOutboxMeta {
            tag: leave.tag,
            write_pk: leave.write_pk,
            put_sig: leave.put_sig,
            carrier_url: leave.carrier_url,
            expires_at,
            is_leave: true,
            batch,
            attempt: 0,
            next_attempt_at: 0,
            leave_reserve_at,
        };
        put(provider, &terminal_outbox_key(&leave_id), &leave_meta)?;
        provider.put(&terminal_outbox_wire_key(&leave_id), &leave.wire)?;
        true
    } else {
        false
    };

    provider.delete_prefix(&outbox_meta_prefix(gid))?;
    provider.delete_prefix(&outbox_wire_prefix(gid))?;
    Ok(idx > 0 || wrote_leave)
}

/// Seals and prepares a terminal `Control::Leave` envelope inside the caller's outer SQLite savepoint without writing
/// to `node/outbox_*` or mutating `carrier_out` / `work`, so `Inner::terminal_exit` can atomically combine sealing,
/// terminal handoff, and `forget()` under one savepoint.
#[allow(clippy::too_many_arguments)]
pub(crate) fn send_terminal_in(
    provider: &SqliteProvider,
    session: &core::Session,
    groups: &mut BTreeMap<Vec<u8>, G>,
    events: &mut Vec<Event>,
    now: u64,
    gid: &[u8],
    payload: &Value,
) -> Result<PreparedTerminalUpload> {
    let me = session.key().to_vec();
    let (joined, epoch, seq, epoch_seq, prior_epoch, prev_epoch_bytes, prev) = {
        let g = groups.get(gid).context("this session is not in that group")?;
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

    let header = Header {
        group: Bytes(gid.to_vec()),
        author: Bytes(me.clone()),
        joined,
        seq,
        epoch_seq,
        prior_epoch,
        epoch,
        prev,
        deps: Vec::new(),
        reply_to: None,
        payload: payload.clone(),
    };
    let plaintext = header.encode();
    let size = plaintext.len() + FRAMING;
    if size > MAX_MESSAGE {
        return Err(SendError::Size(format!("the message is {size} bytes, over the 16 MiB members take")).into());
    }
    let est_epoch_bytes = prev_epoch_bytes.saturating_add(size as u64);
    let max_seqs = u64::from(MAX_AUTHOR_EPOCH_MSGS + CONTROL_EPOCH_HEADROOM_SEQS);
    let max_bytes = (MAX_AUTHOR_EPOCH_BYTES + CONTROL_EPOCH_HEADROOM_BYTES) as u64;
    if epoch_seq > max_seqs || est_epoch_bytes > max_bytes {
        return Err(SendError::EpochCap.into());
    }

    let id = Bytes(held::id(&plaintext).to_vec());
    let (ciphertext, new_epoch_bytes) = {
        let g = groups.get_mut(gid).context("this session is not in that group")?;
        let ciphertext = g.mls.seal(provider, session, &plaintext)?;
        let new_epoch_bytes = prev_epoch_bytes.saturating_add(ciphertext.len() as u64);
        (ciphertext, new_epoch_bytes)
    };
    let (ec, _) = ensure_epoch_keys_in(provider, groups, gid)?;
    let wire = sf::seal_v1(
        &ec.keys.tag,
        &ec.keys.outer_aead_key,
        &ec.keys.nonce_key,
        sf::SF_KIND_HELD_INLINE,
        &ciphertext,
    )?;
    let (write_pk, put_sig) = sf::put_signature_bytes(&ec.keys.write_sk, &ec.keys.tag, &wire);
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
    }
    let record = Record {
        id,
        header,
        opened: now,
        released_deps: Vec::new(),
        send_failed: false,
        delivered: None,
    };
    store_in(provider, gid, &record)?;
    let _ = control_on_open_in_parts(g, &record.header);
    let _ = deliver_in_parts(provider, &me, g, events, now, gid, record)?;
    put(provider, &rec_key(gid), &g.rec)?;

    Ok(PreparedTerminalUpload {
        tag: ec.keys.tag,
        write_pk,
        put_sig,
        carrier_url,
        wire,
    })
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
        self.send_inner(st, gid, payload, reply_to, pinned, true)
    }

    /// Like [`Self::send`], used by `duties::pass()` when flushing pending controls so hitting `SendError::EpochCap`
    /// sets `self_rotate = true` WITHOUT queueing a redundant `Work::Duties` pass (which would bypass `RETRY` backoff
    /// if the ensuing rotation commit fails during a Plane 1 outage, Astra M4 + Opus L8).
    pub(crate) fn send_from_duties(&self, st: &mut State, gid: &[u8], payload: &Value) -> Result<Bytes> {
        self.send_inner(st, gid, payload, None, None, false)
    }

    fn send_inner(
        &self,
        st: &mut State,
        gid: &[u8],
        payload: &Value,
        reply_to: Option<&[u8]>,
        pinned: Option<&[Bytes]>,
        wake_duties_on_epoch_cap: bool,
    ) -> Result<Bytes> {
        let wall_now = crate::now();
        let mono_now = st.mono_ms();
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

        // Enforce sender per-epoch caps matching the receiver's chat cap + explicit control headroom (`+32` slots,
        // `+256 KiB` bytes) so `Control::Leave` and `Control::Lost` still succeed when chat caps are reached.
        let est_epoch_bytes = prev_epoch_bytes.saturating_add(size as u64);
        let max_seqs = if control {
            u64::from(MAX_AUTHOR_EPOCH_MSGS + CONTROL_EPOCH_HEADROOM_SEQS)
        } else {
            u64::from(MAX_AUTHOR_EPOCH_MSGS)
        };
        let max_bytes = if control {
            (MAX_AUTHOR_EPOCH_BYTES + CONTROL_EPOCH_HEADROOM_BYTES) as u64
        } else {
            MAX_AUTHOR_EPOCH_BYTES as u64
        };
        if epoch_seq > max_seqs || est_epoch_bytes > max_bytes {
            st.group_mut(gid)?.self_rotate = true;
            if wake_duties_on_epoch_cap {
                self.work.send(Work::Duties(gid.to_vec())).ok();
            }
            return Err(SendError::EpochCap.into());
        }

        // Check per-group durable outbox cap (`256` items / `64 MiB` wire bytes) BEFORE sealing / consuming MLS gen.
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

        // 2. Snapshot `(g.rec, g.sending)` and step output state BEFORE entering savepoint.
        let saved_rec = st.group(gid)?.rec.clone();
        let saved_sending = st.group(gid)?.sending.clone();
        let mark = st.mark();

        // 3. Savepoint-atomic rate check + seal + Record + outbox_meta/outbox_wire + own_last/own_epoch_state + Rec save.
        let id = Bytes(held::id(&plaintext).to_vec());
        let what = type_of(payload).to_owned();
        let savepoint_res = {
            let State { provider, session, groups, events, .. } = st;
            #[cfg(test)]
            let sp = {
                if FAIL_NEXT_SEND_SAVEPOINT.with(|f| f.replace(false)) {
                    return Err(anyhow::anyhow!("injected begin_savepoint failure"));
                }
                provider.begin_savepoint()?
            };
            #[cfg(not(test))]
            let sp = provider.begin_savepoint()?;
            if !groups
                .get_mut(gid)
                .context("this session is not in that group")?
                .sending
                .take(plaintext.len(), 1.0, mono_now)
            {
                if let Err(rb_err) = sp.rollback() {
                    crate::fail_stop(
                        "sending a held message",
                        &format!("rate limit savepoint rollback failed ({rb_err:#})"),
                    );
                }
                return Err(SendError::Rate.into());
            }
            let body_res = (|| -> Result<(String, bool, bool, bool)> {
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
                    opened: wall_now,
                    released_deps: Vec::new(),
                    send_failed: false,
                    delivered: None,
                };
                store_in(provider, gid, &record)?;
                let control_duties = control_on_open_in_parts(g, &record.header);
                let deliver_duties = deliver_in_parts(provider, &me, g, events, wall_now, gid, record)?;

                let meta = OutboxMeta {
                    id: id.clone(),
                    seq,
                    epoch,
                    tag: ec.keys.tag,
                    write_pk,
                    put_sig,
                    carrier_url: carrier_url.clone(),
                    what,
                    created_at: wall_now,
                    is_control: control,
                    wire_len,
                };
                put(provider, &outbox_meta_key(gid, epoch, seq), &meta)?;
                provider.put(&outbox_wire_key(gid, epoch, seq), &wire)?;

                put(provider, &rec_key(gid), &g.rec)?;
                let needs_rotate =
                    epoch_seq >= SELF_ROTATE_EPOCH_SEQS || new_epoch_bytes >= SELF_ROTATE_EPOCH_BYTES;
                Ok((carrier_url, scrubbed, control_duties || deliver_duties, needs_rotate))
            })();
            resolve_savepoint(sp, "sending a held message", body_res)
        };

        let (carrier_url, scrubbed, wake_duties, needs_rotate) = match savepoint_res {
            Ok(tuple) => tuple,
            Err(err) => {
                st.rollback_mark(mark);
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
        st.carrier_out.push(CarrierOp::EnsureOutboxWorker {
            gid: gid.to_vec(),
            carrier_url,
        });
        if wake_duties || needs_rotate {
            self.work.send(Work::Duties(gid.to_vec())).ok();
        }
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Node, test_support::TestNet};
    use lmk_core::provider::SqliteProvider;
    use serde_json::json;

    #[tokio::test(flavor = "multi_thread")]
    async fn begin_savepoint_failure_does_not_consume_sending_bucket_and_step_mark_rolls_back() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("node.db");
        let net = TestNet::new();
        let (node, _events) = Node::start(SqliteProvider::open(&db_path).unwrap(), net.config(1)).await.unwrap();
        let gid = node.create(net.settings()).unwrap();

        // Stop background tasks so `polling` cannot mutate `st.events` / `st.carrier_out` or drain outbox.
        node.inner.carrier.shutdown_and_wait().await;
        let tasks: Vec<_> = node.inner.tasks.lock().unwrap().drain(..).collect();
        for t in &tasks {
            t.abort();
        }
        for t in tasks {
            let _ = t.await;
        }

        // Leave exactly 1 message token in `g.sending` (using a future monotonic timestamp so wall time during
        // the test does not refill the bucket).
        {
            let mut st = node.inner.lock();
            let future_mono = st.mono_ms().saturating_add(10_000);
            let g = st.group_mut(&gid.0).unwrap();
            for _ in 0..99 {
                assert!(g.sending.take(0, 1.0, future_mono));
            }
            // Seed pre-call step outputs so StepMark rollback preserves existing entries without truncating past them.
            st.warn(None, "pre-existing-warning".into());
            st.carrier_out.push(CarrierOp::SyncSubscriptions);
            st.scrub = true;

            FAIL_NEXT_SEND_SAVEPOINT.with(|f| f.set(true));
            let err = node
                .inner
                .send(&mut st, &gid.0, &json!({ "type": "message", "content": "sp-fail" }), None, None)
                .unwrap_err();
            assert!(format!("{err:#}").contains("injected begin_savepoint failure"), "got: {err:#}");
            assert_eq!(st.events.len(), 1);
            assert_eq!(st.carrier_out.len(), 1);
            assert!(st.scrub);

            // The 1 remaining token must NOT have been consumed by the failed `begin_savepoint()`, so sending now
            // succeeds once and only the subsequent send hits `SendError::Rate`.
            let sent = node
                .inner
                .send(&mut st, &gid.0, &json!({ "type": "message", "content": "sp-recovered" }), None, None)
                .unwrap();
            assert!(st.record(&gid.0, &sent.0).unwrap().is_some());

            let rate_err = node
                .inner
                .send(&mut st, &gid.0, &json!({ "type": "message", "content": "rate-limited" }), None, None)
                .unwrap_err();
            assert!(
                matches!(rate_err.downcast_ref::<SendError>(), Some(SendError::Rate)),
                "expected SendError::Rate after consuming the single remaining token, got: {rate_err:#}"
            );
        }

        // Also verify mid-savepoint failure restores `g.sending` AND `StepMark`.
        let trigger_conn = rusqlite::Connection::open(&db_path).unwrap();
        trigger_conn
            .execute_batch(
                "CREATE TRIGGER fail_send_outbox_meta
                 BEFORE INSERT ON lmk
                 WHEN substr(NEW.key, 1, 17) = X'6e6f64652f6f7574626f785f6d6574612f'
                 BEGIN
                     SELECT RAISE(ABORT, 'injected send outbox failure');
                 END;",
            )
            .unwrap();
        {
            let mut st = node.inner.lock();
            let future_mono = st.mono_ms().saturating_add(200_000);
            let g = st.group_mut(&gid.0).unwrap();
            for _ in 0..99 {
                assert!(g.sending.take(0, 1.0, future_mono));
            }
            st.warn(None, "before-mid-sp-fail".into());
            let err = node
                .inner
                .send(&mut st, &gid.0, &json!({ "type": "message", "content": "mid-sp-fail" }), None, None)
                .unwrap_err();
            assert!(format!("{err:#}").contains("injected send outbox failure"), "got: {err:#}");
            assert_eq!(st.events.len(), 1, "StepMark must truncate deliver_in_parts events on rollback");
        }
        trigger_conn.execute_batch("DROP TRIGGER fail_send_outbox_meta;").unwrap();
        drop(trigger_conn);
        {
            let mut st = node.inner.lock();
            node.inner
                .send(&mut st, &gid.0, &json!({ "type": "message", "content": "after-mid-sp-fail" }), None, None)
                .unwrap();
        }

        node.shutdown().await.unwrap();
    }
}
