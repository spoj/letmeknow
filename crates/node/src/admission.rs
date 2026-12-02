//! Durable crash-safe `#17.` inviter-only admission over a single rendezvous blind S&F carrier URL.
//!
//! - ONLY the inviter (`by`) persists `(invite_sk, invite_pk, carrier_url)` locally in `node/invite_sk/<gid>/<hash>`,
//!   watches `join_req_tag`, stages `PendingAdmission` in `node/admitting/<gid>/<epoch_be>` inside the same `Step`
//!   transaction as `g.mls.commit()` BEFORE `append()`, and publishes `SfJoinResponse::Admitted` ONLY inside
//!   `reading.rs::apply()` when `applied.own && applied.admission.is_some()` (retried on `resume()` across crashes;
//!   scrubbed on permanent `Refused` or lost race).
//! - The inviter encodes `carrier: Some(url)` into the `#17.` invite link whenever `url != https://<domain>` (and
//!   always for `Carrier::Mailbox { url }`), so inviter and joiner are structurally bound to the exact same rendezvous
//!   carrier URL (`link.carrier_url()`).
//! - The joiner persists `PendingJoin` in `node/joining/<sha256(secret)>` BEFORE uploading `SfJoinRequest`, watches
//!   `join_resp_tag` across restarts until a valid `Admitted` passes `Group::join` or the invite expires/cancels
//!   (scrubbing `KeyPackage` on expiry/cancel). Refusals are honored ONLY when authenticated by `sender_eph_pk ==
//!   link.invite_pk` (cryptographic proof of the sole inviter).

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use ed25519_dalek::SigningKey;
use lmk_core::group::{Change, Group, Invited, delete_key_package, is_storage_error, key_package_leaf, key_package_reference};
use lmk_proto::clock::corrected;
use lmk_proto::directory;
use lmk_proto::group::{Carrier, Control, Leaf, Service};
use lmk_proto::links::Invite;
use lmk_proto::peer::{Admitted, Join};
use lmk_proto::sf::{self, SfJoinResponse};
use lmk_proto::{Answer, Bytes};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::{Instant, timeout};
use zeroize::Zeroize;

use crate::carrier::{
    CarrierOp, JOIN_REUPLOAD_BACKOFF_MS, OUTBOX_RETRY_BACKOFF_MS, SavedInviteSk, Upload, UploadCompletion,
    invite_sk_key,
};
use crate::groups::CommitRejected;
use crate::reading::commit_key;
use crate::{G, Inner, Node, Rec, Rule, State, get, now, put, resolve_savepoint};

/// How long `Node::join()` awaits an answer before returning a timeout error (the persisted `PendingJoin` continues
/// watching in the background until expiry or `cancel_join`).
const JOIN_WAIT_LIMIT: Duration = Duration::from_secs(60);
/// Default retention of a joiner's `PendingJoin` record when the link carries no explicit expiry (24 hours).
pub(crate) const JOIN_PENDING_TTL_MS: u64 = 24 * 3600 * 1000;
/// Short grace period after `rule.expires` during which the inviter keeps `invite_sk` subscribed so late-arriving
/// joiners receive an immediate inviter-authenticated `unknown, used or expired` refusal instead of timing out,
/// after which `sweep_expired_invite_sks()` scrubs `node/invite_sk/*` at runtime.
const INVITE_SK_REFUSAL_GRACE_MS: u64 = 60_000;
/// Maximum inbound join requests handled per minute per `(gid, invite_hash)`.
pub(crate) const MAX_JOIN_REQUESTS_PER_MIN: usize = 20;
/// Maximum outbound `Answer::Refused` PUTs per minute per `(gid, invite_hash)`.
pub(crate) const MAX_JOIN_REFUSALS_PER_MIN: usize = 10;
/// Bounded in-process retry schedule when `admit_sf_join` hits a transient error (ms).
const ADMIT_TRANSIENT_RETRY_MS: [u64; 3] = [2_000, 5_000, 10_000];

/// Definitive admission policy refusals (carried on the wire inside `Answer::Refused`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
enum AdmitRefusal {
    /// The answer to a secret no rule admits by: whether it is unknown, used or expired is not told.
    #[error("unknown, used or expired invite")]
    Unknown,
    #[error("its inviter left the group")]
    InviterLeft,
    #[error("this session is a member already")]
    MemberAlready,
    #[error("this invite is for another member")]
    ForAnother,
    #[error("the joining session's device is neither admitted nor an admin, so only an admin admits it, by an admin's invite: an admin invites it, or admits its device (`admitted add`)")]
    NotAdmitted,
}

/// Distinguishes expected policy refusals and unexpected definitive refusals (which warrant an
/// inviter-authenticated terminal `Answer::Refused`) from transient network/race/service errors
/// (which must never emit a terminal `Answer::Refused`).
enum AdmitError {
    /// Expected policy refusal (logged at debug only, no `Event::Warning`).
    Policy(AdmitRefusal),
    /// Unexpected definitive refusal (logged via `Event::Warning` as well as `Answer::Refused`).
    Refused(String),
    Transient(anyhow::Error),
}

/// Decoded inbound `SfJoinRequest` awaiting concurrency and per-invite rate-limit admission.
pub(crate) struct InboundJoinRequest {
    pub(crate) invite_sk: [u8; 32],
    pub(crate) joiner_eph_pk: [u8; 32],
    pub(crate) join: Join,
}

impl Drop for InboundJoinRequest {
    fn drop(&mut self) {
        self.invite_sk.zeroize();
    }
}

/// Proof that both a concurrency permit and a per-`(gid, invite_hash)` rate-limit slot were reserved for this
/// exact inbound join request. Constructible ONLY via [`Inner::try_reserve_join_request_slot`].
pub(crate) struct AdmittedJoinRequest {
    gid: Vec<u8>,
    invite_hash: [u8; 32],
    req: InboundJoinRequest,
    _permit: OwnedSemaphorePermit,
}

impl AdmittedJoinRequest {
    pub(crate) fn gid(&self) -> &[u8] {
        &self.gid
    }
}

fn classify_admit_commit_error(error: anyhow::Error) -> AdmitError {
    if let Some(&refusal) = error.downcast_ref::<AdmitRefusal>() {
        return AdmitError::Policy(refusal);
    }
    if error.is::<CommitRejected>() {
        return AdmitError::Refused(format!("{error:#}"));
    }
    if let Some(refused) = error.downcast_ref::<lmk_membership::Refused>() {
        return if refused.0.is_transient() {
            AdmitError::Transient(error)
        } else {
            AdmitError::Refused(format!("{error:#}"))
        };
    }
    AdmitError::Transient(error)
}

/// Identifies one persisted `node/admitting/<gid>/<epoch_be>` row and its matching `admitting_retry` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AdmittingKey {
    pub gid: Vec<u8>,
    pub epoch: u64,
}

/// Disposition of a persisted `node/admitting/<gid>/<epoch>` row across startup recovery, polling retries,
/// and URL recovery/wipe re-enqueue.
pub(crate) enum AdmissionDisposition {
    /// Delete the row, remove its retry entry, and mark `scrub = true`.
    /// Invariant (F23): NEVER returned while `g.mls.posted().is_some()`, `g.mls.epoch() <= pending.epoch`,
    /// or an upload for the row is currently in flight.
    Drop,
    /// Keep the SQLite row untouched; remove any stale `admitting_retry` entry if `clear_retry` is true.
    Keep { clear_retry: bool },
    /// Committed and unexpired with its `Admitted` payload present: ready to enqueue.
    Enqueue(Box<Admitted>),
}

pub(crate) fn joining_prefix() -> &'static [u8] {
    b"node/joining/"
}

pub(crate) fn joining_key(secret_hash: &[u8; 32]) -> Vec<u8> {
    [joining_prefix(), secret_hash.as_slice()].concat()
}

pub(crate) fn admitting_prefix(gid: &[u8]) -> Vec<u8> {
    [b"node/admitting/".as_slice(), gid, b"/"].concat()
}

pub(crate) fn admitting_key(gid: &[u8], epoch: u64) -> Vec<u8> {
    [admitting_prefix(gid).as_slice(), &epoch.to_be_bytes()].concat()
}

pub(crate) fn parse_admitting_key(key: &[u8]) -> Option<(Vec<u8>, u64)> {
    // Key format: `node/admitting/<gid>/<epoch_be(8)>`
    let rest = key.strip_prefix(b"node/admitting/")?;
    if rest.len() < 10 {
        return None;
    }
    let sep = rest.len() - 9;
    if rest[sep] != b'/' {
        return None;
    }
    let gid = rest[..sep].to_vec();
    let epoch = u64::from_be_bytes(rest[sep + 1..].try_into().ok()?);
    Some((gid, epoch))
}

/// Capped backoff ladder for retrying a retained `Admitted` Welcome payload after local SQLite storage faults
/// (`500 ms -> 1 s -> 2 s -> 5 s -> 10 s -> 30 s`, capping at `30 s` until `PendingJoin` expires, Astra M1).
const WELCOME_RETRY_BACKOFF_MS: [u64; 6] = [500, 1_000, 2_000, 5_000, 10_000, 30_000];

/// In-memory retained `Admitted` Welcome response whose local `welcomed()` hit a storage fault, kept for capped
/// local retry without re-uploading a carrier-deduped `SfJoinRequest` (Astra M1).
#[derive(Clone)]
pub(crate) struct PendingWelcome {
    pub(crate) admitted: Admitted,
    pub(crate) retry: crate::carrier::OutboxLane,
}

/// Joiner-side durable state persisted at `node/joining/<sha256(secret)>` BEFORE uploading `SfJoinRequest`.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PendingJoin {
    pub secret: [u8; 16],
    pub domain: String,
    pub service_key: [u8; 32],
    pub group: [u8; 16],
    pub by: [u8; 32],
    pub joined: u64,
    pub invite_pk: [u8; 32],
    pub carrier_url: String,
    pub key_package: Bytes,
    pub key_package_ref: [u8; 32],
    pub joiner_eph_sk: [u8; 32],
    pub joiner_eph_pk: [u8; 32],
    pub join_req_tag: [u8; 32],
    pub join_resp_tag: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leave: Option<Bytes>,
    pub expires: u64,
    /// Machine-local wall-clock creation timestamp (`clock::now()`), used by stopped-session GC (`has_pending_joins`)
    /// and owner expiry checks so cross-process or post-restart `clock::READING` offset differences never expire
    /// unexpired joins prematurely (Astra R5 Med #6 / R6 M3).
    #[serde(default)]
    pub created_local_ms: u64,
}

impl PendingJoin {
    /// Returns `true` iff this pending join has reached its 24 h TTL, using machine-local `created_local_ms`
    /// whenever present (`> 0`) so restart with zero offset cannot cancel a join created under a negative clock
    /// offset (Astra R6 M3); for legacy rows (`created_local_ms == 0`), consumes an atomic `Option<u64>` from
    /// `clock::corrected_if_synced()` (Astra R7 M3 / R8 M4), refusing to expire before clock sync unless `now_local`
    /// is already past `expires + MAX_OFFSET`.
    pub(crate) fn is_expired(&self, now_local: u64, now_corrected: Option<u64>) -> bool {
        if self.created_local_ms > 0 {
            now_local >= self.created_local_ms.saturating_add(JOIN_PENDING_TTL_MS)
        } else {
            match now_corrected {
                Some(corrected) => corrected >= self.expires,
                None => now_local >= self.expires.saturating_add(lmk_proto::clock::MAX_OFFSET),
            }
        }
    }

    /// Machine-local timestamp (ms) at which this pending join next expires (used by `State::next_poll`).
    pub(crate) fn next_expiry_local(&self, now_local: u64, now_corrected: Option<u64>) -> u64 {
        if self.created_local_ms > 0 {
            self.created_local_ms.saturating_add(JOIN_PENDING_TTL_MS)
        } else {
            match now_corrected {
                Some(corrected) => now_local.saturating_add(self.expires.saturating_sub(corrected)),
                None => self.expires.saturating_add(lmk_proto::clock::MAX_OFFSET),
            }
        }
    }
}

impl Drop for PendingJoin {
    fn drop(&mut self) {
        self.secret.zeroize();
        self.joiner_eph_sk.zeroize();
    }
}

/// Admitter-side durable state persisted at `node/admitting/<gid>/<epoch_be>` inside the SAME `Step` tx as
/// `g.mls.commit()` BEFORE `append()`.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PendingAdmission {
    pub epoch: u64,
    pub key_package_ref: [u8; 32],
    pub joiner_eph_pk: [u8; 32],
    /// Sole inviter's ephemeral X25519 secret key (authenticates `SfJoinResponse` with `wire[1..33] == invite_pk`).
    pub invite_sk: [u8; 32],
    pub join_resp_tag: [u8; 32],
    pub join_resp_write_sk: [u8; 32],
    pub carrier_url: String,
    pub committed: bool,
    pub created_at: u64,
    pub expires: u64,
    /// Machine-local expiry deadline immune to cold-start `clock::READING` offset absence before the first
    /// membership response syncs the clock (Astra R8 M5).
    #[serde(default)]
    pub expires_local_ms: u64,
}

impl PendingAdmission {
    pub(crate) fn is_expired(&self, now_local: u64, now_corrected: Option<u64>) -> bool {
        if self.expires_local_ms > 0 {
            now_local >= self.expires_local_ms
        } else {
            match now_corrected {
                Some(corrected) => corrected >= self.expires,
                None => now_local >= self.expires.saturating_add(lmk_proto::clock::MAX_OFFSET),
            }
        }
    }
}

impl Drop for PendingAdmission {
    fn drop(&mut self) {
        self.invite_sk.zeroize();
        self.join_resp_write_sk.zeroize();
    }
}

impl Node {
    /// Creates an inviter-only `#17.` invite valid for `valid` milliseconds.
    ///
    /// Persists `(invite_sk, invite_pk, carrier_url)` locally in `node/invite_sk/<gid>/<hash>` and starts watching
    /// `join_req_tag`. Encodes `carrier: Some(url)` whenever `url != https://<domain>` (and always for
    /// `Carrier::Mailbox { url }`) so inviter and joiner always rendezvous on the exact same URL. When `to` is `None`,
    /// records `Control::Invite { hash, expires }` in the group (without `invite_sk`).
    pub async fn invite(&self, gid: &[u8], valid: u64, to: Option<&[u8]>) -> Result<Invite> {
        // Resolve `Directory` before snapshotting `SavedInviteSk.carrier_url` so fresh split-host
        // `Carrier::Directory` inviters adopt and advertise the real external carrier URL.
        let dir_target = {
            let st = self.inner.read_state();
            let g = st.group(gid)?;
            if matches!(st.effective_carrier(gid), Some(Carrier::Directory) | None)
                && let Service::Serve { domain, key, .. } = g.mls.settings().membership
                && let Ok(key_arr) = <[u8; 32]>::try_from(key.0.as_slice())
            {
                Some((domain, key_arr))
            } else {
                None
            }
        };
        if let Some((domain, key_arr)) = dir_target {
            let _ = self.inner.resolve_directory_url(&domain, &key_arr).await;
            let needs_adopt = {
                let st = self.inner.read_state();
                st.group(gid)
                    .ok()
                    .and_then(|g| st.desired_carrier_for_adoption(gid).ok().map(|d| d != g.mls.carrier()))
                    .unwrap_or(false)
            };
            if needs_adopt {
                let _ = self
                    .inner
                    .commit(gid, |st, g| {
                        let desired = st.desired_carrier_for_adoption(g.mls.id())?;
                        Ok((desired != g.mls.carrier()).then(|| Change {
                            leaf: Some(st.session.leaf.clone()),
                            carrier: desired,
                            ..Change::default()
                        }))
                    })
                    .await;
            }
        }

        let secret: [u8; 16] = lmk_core::random();
        let by = self.key();
        let now_local = now();
        let synced_now = lmk_proto::clock::correct_if_synced(now_local);
        let issued_local_only = synced_now.is_none();
        let expires = synced_now.unwrap_or(now_local).saturating_add(valid);
        let expires_local_ms = now_local
            .saturating_add(valid)
            .saturating_add(INVITE_SK_REFUSAL_GRACE_MS);
        let to = to.map(|key| Bytes(key.to_vec()));
        let (invite_sk, invite_pk) = sf::x25519_keypair();
        let (hash, joined, link_carrier) = {
            let mut st = self.inner.lock();
            let g = st.group(gid)?;
            let joined = g.mls.joined(&by.0).context("a member of its group")?;
            let hash = Invited::new(by.clone(), joined, &secret).hash(gid);
            let hash_arr: [u8; 32] = hash.0.as_slice().try_into().context("invite hash is 32 bytes")?;
            let Service::Serve { domain, .. } = g.mls.settings().membership else {
                bail!("unsupported membership service");
            };
            let active_url = g.mls.carrier().to_owned();
            let default_url = directory::carrier_url(&domain);
            let is_mailbox = match st.effective_carrier(gid) {
                Some(Carrier::Mailbox { .. }) => true,
                Some(Carrier::Directory) | None => false,
                Some(Carrier::Newer(_)) => bail!("unsupported carrier"),
            };
            let link_carrier = if is_mailbox || active_url != default_url {
                Some(active_url.clone())
            } else {
                None
            };
            let sk_rec = SavedInviteSk {
                sk: *invite_sk,
                pk: invite_pk,
                carrier_url: active_url,
                expires: expires.saturating_add(INVITE_SK_REFUSAL_GRACE_MS),
                expires_local_ms,
                issued_local_only,
            };
            put(&st.provider, &invite_sk_key(gid, &hash_arr), &sk_rec)?;
            st.invite_sks.insert((gid.to_vec(), hash_arr), sk_rec);
            st.group_mut(gid)?.rec.invites.push(Rule {
                hash: hash.clone(),
                expires,
                by: by.clone(),
                joined,
                to: to.clone(),
            });
            st.save(gid)?;
            st.carrier_out.push(CarrierOp::SyncSubscriptions);
            (hash, joined, link_carrier)
        };
        match to {
            Some(_) => self.inner.caught_up(gid).await?,
            None => {
                let rule = serde_json::to_value(Control::Invite { hash, expires })?;
                self.send(gid, &rule, None).await?;
            }
        }
        let st = self.inner.read_state();
        let g = st.group(gid)?;
        let Service::Serve { domain, key, .. } = g.mls.settings().membership else {
            bail!("unsupported membership service");
        };
        Ok(Invite {
            secret,
            domain,
            key: key.0.as_slice().try_into()?,
            group: gid.try_into()?,
            by: by.0.as_slice().try_into()?,
            joined,
            invite_pk,
            carrier: link_carrier,
        })
    }

    /// Joins through a `#17.` invite link over the link's single rendezvous S&F carrier.
    ///
    /// Persists `PendingJoin` in `node/joining/<sha256(secret)>` BEFORE uploading `SfJoinRequest`, watches
    /// `join_resp_tag` across restarts until a valid `Admitted` passes `Group::join` or an inviter-authenticated
    /// refusal arrives, and returns the joined group id.
    pub async fn join(&self, link: &Invite, leave: Option<Bytes>) -> Result<Bytes> {
        self.inner.join_link(link, leave, JOIN_WAIT_LIMIT).await
    }

    /// Cancels an in-flight durable join for `link`, deleting its `KeyPackage` and scrubbing `node/joining/*`.
    pub fn cancel_join(&self, link: &Invite) -> Result<()> {
        let secret_hash: [u8; 32] = Sha256::digest(link.secret).into();
        let mut st = self.inner.lock();
        st.cancel_pending_join(&secret_hash)
    }
}

/// Whether an invite `Rule` has expired: when the invite was issued before any home-service clock reading existed
/// (`issued_local_only`), compares in the local clock domain matching `rule_expires` (Astra R11 M4); otherwise when
/// the home service clock is synced (`now_corrected.is_some()`), honors the authoritative service clock
/// (`corrected >= rule_expires`, preventing NTP wall-clock rollback from extending an expired invite — Astra R10 M4);
/// when unsynced on cold start, falls back to the inviter's local `SavedInviteSk.expires_local_ms` deadline (minus
/// refusal grace) or `MAX_OFFSET` for legacy rows (Astra R9 M4).
fn rule_expired(
    rule_expires: u64,
    saved_sk_expires_local_ms: u64,
    issued_local_only: bool,
    now_local: u64,
    now_corrected: Option<u64>,
) -> bool {
    if issued_local_only && saved_sk_expires_local_ms > 0 {
        now_local >= saved_sk_expires_local_ms.saturating_sub(INVITE_SK_REFUSAL_GRACE_MS)
    } else if let Some(corrected) = now_corrected {
        corrected >= rule_expires
    } else if saved_sk_expires_local_ms > 0 {
        now_local >= saved_sk_expires_local_ms.saturating_sub(INVITE_SK_REFUSAL_GRACE_MS)
    } else {
        now_local >= rule_expires.saturating_add(lmk_proto::clock::MAX_OFFSET)
    }
}

/// Whether `g`, as it stands, admits a joiner by its key and leaf data, by an invite, as the inviter `me`.
fn admits(
    g: &G,
    me: &[u8],
    (joiner, leaf): &(Vec<u8>, Leaf),
    rule: &Rule,
    saved_sk_expires_local_ms: u64,
    issued_local_only: bool,
) -> std::result::Result<(), AdmitRefusal> {
    let members = g.mls.members();
    let now_local = now();
    let now_corr = lmk_proto::clock::correct_if_synced(now_local);
    if rule_expired(rule.expires, saved_sk_expires_local_ms, issued_local_only, now_local, now_corr) || g.mls.used(&rule.hash.0) {
        return Err(AdmitRefusal::Unknown);
    }
    if !(g.mls.joined(&rule.by.0) == Some(rule.joined) && g.left(&rule.by.0).is_none()) {
        return Err(AdmitRefusal::InviterLeft);
    }
    if !rule.to.as_ref().is_none_or(|to| to.0 == *joiner) {
        return Err(AdmitRefusal::ForAnother);
    }
    if !members.iter().all(|member| member.key != *joiner) {
        return Err(AdmitRefusal::MemberAlready);
    }
    if !(g.mls.admits(leaf) || (g.mls.admin(me) && g.mls.admin(&rule.by.0))) {
        return Err(AdmitRefusal::NotAdmitted);
    }
    Ok(())
}

impl State {
    /// Loads persisted `node/joining/*` records on startup.
    pub(crate) fn load_pending_joins(&mut self) -> Result<()> {
        self.pending_joins.clear();
        let prefix = joining_prefix();
        for (key, value) in self.provider.list_prefix(prefix)? {
            let Some(rest) = key.strip_prefix(prefix) else { continue };
            let Ok(secret_hash) = <[u8; 32]>::try_from(rest) else { continue };
            if let Ok(pending) = serde_json::from_slice::<PendingJoin>(&value) {
                self.pending_joins.insert(secret_hash, pending);
            }
        }
        Ok(())
    }

    /// Atomically deletes a `PendingJoin` and its unused `KeyPackage` inside a SQLite savepoint so any storage
    /// failure propagates cleanly and never drops `pending_joins` while leaving SQLite/OpenMLS state behind
    /// (Opus L13a).
    pub(crate) fn cancel_pending_join(&mut self, secret_hash: &[u8; 32]) -> Result<()> {
        let Some(pending) = self.pending_joins.get(secret_hash).cloned() else {
            self.joining_retry.remove(secret_hash);
            self.pending_welcomes.remove(secret_hash);
            return Ok(());
        };
        let sp = self.provider.begin_savepoint()?;
        let body_res = (|| -> Result<()> {
            delete_key_package(&self.provider, &pending.key_package.0)?;
            self.provider.delete(&joining_key(secret_hash))?;
            Ok(())
        })();
        resolve_savepoint(sp, "cancelling a pending join", body_res)?;
        self.pending_joins.remove(secret_hash);
        self.joining_retry.remove(secret_hash);
        self.pending_welcomes.remove(secret_hash);
        self.scrub = true;
        self.carrier_out.push(CarrierOp::SyncSubscriptions);
        Ok(())
    }

    /// Sweeps expired `node/joining/*` records at runtime and scrubs their `KeyPackage`s.
    pub(crate) fn sweep_expired_joins(&mut self) -> Result<()> {
        let now_local = now();
        let now_corrected = lmk_proto::clock::correct_if_synced(now_local);
        let expired: Vec<[u8; 32]> = self
            .pending_joins
            .iter()
            .filter(|(_, p)| p.is_expired(now_local, now_corrected))
            .map(|(h, _)| *h)
            .collect();
        for hash in expired {
            self.cancel_pending_join(&hash)?;
        }
        Ok(())
    }

    /// Sweeps expired inviter-only `node/invite_sk/*` records at runtime.
    pub(crate) fn sweep_expired_invite_sks(&mut self) -> Result<()> {
        let now_local = now();
        let now_corrected = lmk_proto::clock::correct_if_synced(now_local);
        let expired: Vec<(Vec<u8>, [u8; 32])> = self
            .invite_sks
            .iter()
            .filter(|(_, sk)| sk.is_expired(now_local, now_corrected))
            .map(|(k, _)| k.clone())
            .collect();
        if !expired.is_empty() {
            for (gid, hash) in expired {
                self.invite_sks.remove(&(gid.clone(), hash));
                self.provider.delete(&invite_sk_key(&gid, &hash))?;
            }
            self.scrub = true;
            self.carrier_out.push(CarrierOp::SyncSubscriptions);
        }
        Ok(())
    }

    /// Re-enqueues `Upload` for every unexpired persisted `PendingJoin` on startup `resume()`, and scrubs expired ones.
    pub(crate) fn resume_pending_joins(&mut self) -> Result<()> {
        let now_local = now();
        let now_corrected = lmk_proto::clock::correct_if_synced(now_local);
        let keys: Vec<[u8; 32]> = self.pending_joins.keys().copied().collect();
        for secret_hash in keys {
            let pending = self.pending_joins[&secret_hash].clone();
            if self.groups.contains_key(pending.group.as_slice()) {
                self.pending_joins.remove(&secret_hash);
                self.joining_retry.remove(&secret_hash);
                self.provider.delete(&joining_key(&secret_hash))?;
                self.scrub = true;
                continue;
            }
            if pending.is_expired(now_local, now_corrected) {
                self.cancel_pending_join(&secret_hash)?;
                continue;
            }
            if let Err(err) = self.enqueue_join_request(secret_hash, &pending) {
                tracing::warn!("skipping invalid persisted pending join: {err:#}");
            }
        }
        Ok(())
    }

    /// Seals and enqueues `SfJoinRequest` for a persisted `PendingJoin`.
    pub(crate) fn enqueue_join_request(&mut self, secret_hash: [u8; 32], pending: &PendingJoin) -> Result<()> {
        let op = seal_join_request(secret_hash, pending)?;
        self.joining_retry.entry(secret_hash).or_default().begin();
        self.carrier_out.push(op);
        Ok(())
    }

    /// Handles post-PUT completion for an outbound `SfJoinRequest`.
    pub(crate) fn finish_join_request_upload(&mut self, secret_hash: [u8; 32], ok: bool, now_ms: u64) {
        if !self.pending_joins.contains_key(&secret_hash) || self.pending_welcomes.contains_key(&secret_hash) {
            self.joining_retry.remove(&secret_hash);
            self.quiet = true;
            return;
        }
        let ladder: &[u64] = if ok { &JOIN_REUPLOAD_BACKOFF_MS } else { &OUTBOX_RETRY_BACKOFF_MS };
        self.joining_retry
            .entry(secret_hash)
            .or_default()
            .finish_always_advance(now_ms, ladder);
    }

    /// Single cleanup path for a `node/admitting/<gid>/<epoch>` row: deletes the SQLite row, removes its in-process
    /// retry entry, and marks `scrub = true`.
    pub(crate) fn drop_admission(&mut self, key: &AdmittingKey) -> Result<()> {
        self.provider.delete(&admitting_key(&key.gid, key.epoch))?;
        self.admitting_retry.remove(&(key.gid.clone(), key.epoch));
        self.scrub = true;
        Ok(())
    }

    /// Shared disposition logic for `node/admitting/*` rows across `resume_committed_admissions`,
    /// `poll_admission_outbox`, `reenqueue_admission_outbox_for_url`, and `duties::expire`.
    ///
    /// F23 invariant: NEVER returns [`AdmissionDisposition::Drop`] while `g.mls.posted().is_some()`,
    /// `g.mls.epoch() <= pending.epoch`, or an upload for the row is currently in flight.
    pub(crate) fn admission_disposition(
        &self,
        key: &AdmittingKey,
        pending: &PendingAdmission,
        now_local: u64,
        now_corrected: Option<u64>,
    ) -> Result<AdmissionDisposition> {
        let mls_in_flight = self
            .groups
            .get(&key.gid)
            .is_some_and(|g| g.mls.posted().is_some() || g.mls.epoch() <= pending.epoch);
        let upload_in_flight = self
            .admitting_retry
            .get(&(key.gid.clone(), key.epoch))
            .is_some_and(|r| r.is_in_flight());
        let still_in_flight = mls_in_flight || upload_in_flight;

        if pending.is_expired(now_local, now_corrected) {
            return Ok(if still_in_flight {
                AdmissionDisposition::Keep { clear_retry: false }
            } else {
                AdmissionDisposition::Drop
            });
        }
        if !pending.committed {
            return Ok(AdmissionDisposition::Keep { clear_retry: true });
        }
        match get::<Admitted>(&self.provider, &commit_key(&key.gid, pending.epoch))? {
            Some(admitted) => Ok(AdmissionDisposition::Enqueue(Box::new(admitted))),
            None if still_in_flight => Ok(AdmissionDisposition::Keep { clear_retry: false }),
            None => Ok(AdmissionDisposition::Drop),
        }
    }

    /// Handles post-PUT completion for a committed `node/admitting/<gid>/<epoch>` response.
    pub(crate) fn finish_join_response_upload(&mut self, gid: &[u8], epoch: u64, ok: bool, now_ms: u64) {
        let retry_key = (gid.to_vec(), epoch);
        if !self.groups.contains_key(gid) {
            self.admitting_retry.remove(&retry_key);
            return;
        }
        let key = admitting_key(gid, epoch);
        match self.provider.get(&key) {
            Ok(Some(_)) if ok => {
                if let Err(err) = self.drop_admission(&AdmittingKey { gid: gid.to_vec(), epoch }) {
                    tracing::warn!("deleting completed admission row failed: {err:#}");
                    self.admitting_retry
                        .entry(retry_key)
                        .or_default()
                        .finish(false, now_ms, &OUTBOX_RETRY_BACKOFF_MS);
                }
            }
            Ok(Some(_)) => {
                self.admitting_retry
                    .entry(retry_key)
                    .or_default()
                    .finish(false, now_ms, &OUTBOX_RETRY_BACKOFF_MS);
            }
            Ok(None) => {
                self.admitting_retry.remove(&retry_key);
            }
            Err(err) => {
                tracing::warn!("checking admission row failed: {err:#}");
                self.admitting_retry
                    .entry(retry_key)
                    .or_default()
                    .finish(false, now_ms, &OUTBOX_RETRY_BACKOFF_MS);
            }
        }
    }

    /// Updates or drops `node/admitting/<gid>/<ending>` inside `reading.rs::apply()`'s savepoint.
    /// Returns `Ok(Some((pending, admitted)))` when a committed admission must be sealed & enqueued AFTER the
    /// savepoint releases.
    pub(crate) fn commit_admission_db(
        provider: &lmk_core::provider::SqliteProvider,
        g: &crate::G,
        gid: &[u8],
        ending: u64,
        admitted: Option<&Admitted>,
    ) -> Result<Option<(PendingAdmission, Admitted)>> {
        let key = admitting_key(gid, ending);
        let Some(mut pending) = get::<PendingAdmission>(provider, &key)? else {
            return Ok(None);
        };
        let Some(admitted) = admitted else {
            provider.delete(&key)?;
            return Ok(None);
        };
        let matches_add = g
            .mls
            .added()
            .iter()
            .any(|a| a.epoch == ending + 1 && a.key_package_ref == pending.key_package_ref);
        if !matches_add {
            provider.delete(&key)?;
            return Ok(None);
        }
        pending.committed = true;
        let now_local = now();
        pending.expires = pending.expires.max(corrected().saturating_add(JOIN_PENDING_TTL_MS));
        pending.expires_local_ms = pending.expires_local_ms.max(now_local.saturating_add(JOIN_PENDING_TTL_MS));
        put(provider, &key, &pending)?;
        Ok(Some((pending, admitted.clone())))
    }

    /// Runs AFTER `reading.rs::apply()`'s savepoint commits: enqueues the committed admission upload or clears any
    /// stale retry entry if the admission was dropped.
    pub(crate) fn finish_admission_after_apply(
        &mut self,
        gid: &[u8],
        ending: u64,
        to_enqueue: Option<(PendingAdmission, Admitted)>,
    ) -> Result<()> {
        match to_enqueue {
            Some((pending, admitted)) => self.enqueue_committed_admission(gid, &pending, &admitted),
            None => {
                self.admitting_retry.remove(&(gid.to_vec(), ending));
                Ok(())
            }
        }
    }

    /// Seals and enqueues `Upload` for a committed `PendingAdmission`, authenticated by `pending.invite_sk`
    /// so `wire[1..33] == invite_pk`.
    fn enqueue_committed_admission(&mut self, gid: &[u8], pending: &PendingAdmission, admitted: &Admitted) -> Result<()> {
        let resp: SfJoinResponse = Answer::Ok(admitted.clone());
        let inner = serde_json::to_vec(&resp)?;
        let wire = sf::seal_v2_with_key(
            &pending.join_resp_tag,
            &pending.joiner_eph_pk,
            &pending.invite_sk,
            sf::SF_KIND_JOIN_RESPONSE,
            &inner,
        )?;
        self.admitting_retry.entry((gid.to_vec(), pending.epoch)).or_default().begin();
        self.carrier_out.push(CarrierOp::Upload {
            upload: Box::new(Upload {
                tag: pending.join_resp_tag,
                write_sk: SigningKey::from_bytes(&pending.join_resp_write_sk),
                wire,
                carrier_url: pending.carrier_url.clone(),
            }),
            then: UploadCompletion::JoinResponse {
                gid: gid.to_vec(),
                admitting_epoch: Some(pending.epoch),
            },
        });
        Ok(())
    }

    /// Scans `node/admitting/*` on startup `resume()`: re-enqueues `Upload` for any `committed == true`
    /// record whose HTTP upload was interrupted by a crash, drops stale retry entries for uncommitted rows, and scrubs
    /// expired records only once no commit is posted and the group has moved past `pending.epoch`.
    pub(crate) fn resume_committed_admissions(&mut self) -> Result<()> {
        let now_local = now();
        let now_corrected = lmk_proto::clock::correct_if_synced(now_local);
        let rows = self.provider.list_prefix(b"node/admitting/")?;
        for (raw_key, value) in rows {
            let Ok(pending) = serde_json::from_slice::<PendingAdmission>(&value) else {
                continue;
            };
            let Some((gid, epoch)) = parse_admitting_key(&raw_key) else { continue };
            let key = AdmittingKey { gid, epoch };
            match self.admission_disposition(&key, &pending, now_local, now_corrected)? {
                AdmissionDisposition::Drop => self.drop_admission(&key)?,
                AdmissionDisposition::Keep { clear_retry } => {
                    if clear_retry {
                        self.admitting_retry.remove(&(key.gid, key.epoch));
                    }
                }
                AdmissionDisposition::Enqueue(admitted) => {
                    self.enqueue_committed_admission(&key.gid, &pending, &admitted)?;
                }
            }
        }
        Ok(())
    }

    /// Drives bounded in-process retries for committed `node/admitting/*` and unexpired `pending_joins` from `poll()`.
    pub(crate) fn poll_admission_outbox(&mut self, mono_now: u64) -> Result<()> {
        let now_local = now();
        let now_corrected = lmk_proto::clock::correct_if_synced(now_local);
        let due_admissions: Vec<(Vec<u8>, u64)> = self
            .admitting_retry
            .iter()
            .filter(|(_, r)| r.is_due(mono_now))
            .map(|(k, _)| k.clone())
            .collect();
        for (gid, epoch) in due_admissions {
            let key = AdmittingKey { gid: gid.clone(), epoch };
            let pending = match get::<PendingAdmission>(&self.provider, &admitting_key(&gid, epoch)) {
                Ok(Some(pending)) => pending,
                Ok(None) => {
                    self.admitting_retry.remove(&(gid, epoch));
                    continue;
                }
                Err(err) => {
                    tracing::warn!("reading admitting row for {} epoch {} failed: {err:#}", crate::hex(&gid), epoch);
                    self.admitting_retry
                        .entry((gid, epoch))
                        .or_default()
                        .finish(false, mono_now, &OUTBOX_RETRY_BACKOFF_MS);
                    continue;
                }
            };
            let step_res = (|| -> Result<()> {
                match self.admission_disposition(&key, &pending, now_local, now_corrected)? {
                    AdmissionDisposition::Drop => self.drop_admission(&key)?,
                    AdmissionDisposition::Keep { clear_retry } => {
                        if clear_retry {
                            self.admitting_retry.remove(&(gid.clone(), epoch));
                        }
                    }
                    AdmissionDisposition::Enqueue(admitted) => {
                        self.enqueue_committed_admission(&gid, &pending, &admitted)?;
                    }
                }
                Ok(())
            })();
            if let Err(err) = step_res {
                tracing::warn!("polling admitting row for {} epoch {} failed: {err:#}", crate::hex(&gid), epoch);
                self.admitting_retry
                    .entry((gid, epoch))
                    .or_default()
                    .finish(false, mono_now, &OUTBOX_RETRY_BACKOFF_MS);
            }
        }

        let due_joins: Vec<[u8; 32]> = self
            .joining_retry
            .iter()
            .filter(|(h, r)| r.is_due(mono_now) && !self.pending_welcomes.contains_key(*h))
            .map(|(h, _)| *h)
            .collect();
        for secret_hash in due_joins {
            let Some(pending) = self.pending_joins.get(&secret_hash).cloned() else {
                self.joining_retry.remove(&secret_hash);
                continue;
            };
            if pending.is_expired(now_local, now_corrected) {
                self.cancel_pending_join(&secret_hash)?;
                continue;
            }
            if let Err(err) = self.enqueue_join_request(secret_hash, &pending) {
                tracing::warn!("retrying pending join failed: {err:#}");
                self.joining_retry.remove(&secret_hash);
            }
        }
        Ok(())
    }

    /// Marks every due retained `PendingWelcome` in flight and returns its `secret_hash` for async retry in `polling()`.
    pub(crate) fn take_due_pending_welcomes(&mut self, now_ms: u64) -> Vec<[u8; 32]> {
        let mut due = Vec::new();
        for (&secret_hash, pw) in &mut self.pending_welcomes {
            if self.pending_joins.contains_key(&secret_hash) && pw.retry.is_due(now_ms) {
                pw.retry.begin();
                due.push(secret_hash);
            }
        }
        self.pending_welcomes.retain(|h, _| self.pending_joins.contains_key(h));
        due
    }

    /// Immediately re-enqueues any committed `node/admitting/*` and unexpired `pending_joins` targeting `url`
    /// (called on `on_url_recovered()` and `on_store_epoch_changed()`), while scrubbing expired non-in-flight rows
    /// and rows missing `commit_key`.
    pub(crate) fn reenqueue_admission_outbox_for_url(&mut self, url: &str) -> Result<()> {
        let now_local = now();
        let now_corrected = lmk_proto::clock::correct_if_synced(now_local);
        let rows = self.provider.list_prefix(b"node/admitting/")?;
        for (raw_key, value) in rows {
            let Ok(pending) = serde_json::from_slice::<PendingAdmission>(&value) else { continue };
            let Some((gid, epoch)) = parse_admitting_key(&raw_key) else { continue };
            let key = AdmittingKey { gid, epoch };
            match self.admission_disposition(&key, &pending, now_local, now_corrected)? {
                AdmissionDisposition::Drop => self.drop_admission(&key)?,
                AdmissionDisposition::Keep { clear_retry } => {
                    if clear_retry {
                        self.admitting_retry.remove(&(key.gid, key.epoch));
                    }
                }
                AdmissionDisposition::Enqueue(admitted) => {
                    if pending.carrier_url != url {
                        continue;
                    }
                    if self.admitting_retry.get(&(key.gid.clone(), key.epoch)).is_some_and(|r| r.is_in_flight()) {
                        continue;
                    }
                    self.admitting_retry.entry((key.gid.clone(), key.epoch)).or_default().rearm();
                    self.enqueue_committed_admission(&key.gid, &pending, &admitted)?;
                }
            }
        }

        let join_keys: Vec<[u8; 32]> = self
            .pending_joins
            .iter()
            .filter(|(h, p)| {
                !p.is_expired(now_local, now_corrected)
                    && p.carrier_url == url
                    && !self.pending_welcomes.contains_key(*h)
                    && !self.joining_retry.get(*h).is_some_and(|r| r.is_in_flight())
            })
            .map(|(h, _)| *h)
            .collect();
        for secret_hash in join_keys {
            let pending = self.pending_joins[&secret_hash].clone();
            self.joining_retry.entry(secret_hash).or_default().rearm();
            if let Err(err) = self.enqueue_join_request(secret_hash, &pending) {
                tracing::warn!("re-enqueueing pending join for {url} failed: {err:#}");
            }
        }
        Ok(())
    }

    /// The epoch the Add of the joiner with this KeyPackage moved from, if its leaf has not updated since and this
    /// session made that Add, which keeps its answer.
    fn logged_commit(&self, gid: &[u8], key_package: &[u8]) -> Result<Option<u64>> {
        let g = self.group(gid)?;
        if !g.mls.unchanged(&self.provider, key_package)? {
            return Ok(None);
        }
        let reference = key_package_reference(&self.provider, key_package)?;
        let Some(added) = g.mls.added().iter().rev().find(|added| added.key_package_ref == reference) else {
            return Ok(None);
        };
        let epoch = added.epoch - 1;
        Ok(self.provider.get(&commit_key(gid, epoch))?.is_some().then_some(epoch))
    }
}

fn seal_join_request(secret_hash: [u8; 32], pending: &PendingJoin) -> Result<CarrierOp> {
    let invited = Invited::new(Bytes(pending.by.to_vec()), pending.joined, &pending.secret);
    let hash_arr: [u8; 32] = invited.hash(&pending.group).0.as_slice().try_into()?;
    let req_ch = sf::join_req_keys(&pending.group, &hash_arr);
    let join = Join {
        group: Bytes(pending.group.to_vec()),
        by: Bytes(pending.by.to_vec()),
        joined: pending.joined,
        secret: Bytes(pending.secret.to_vec()),
        key_package: pending.key_package.clone(),
        leave: pending.leave.clone(),
    };
    let inner = serde_json::to_vec(&join)?;
    let wire = sf::seal_v2_with_key(
        &req_ch.tag,
        &pending.invite_pk,
        &pending.joiner_eph_sk,
        sf::SF_KIND_JOIN_REQUEST,
        &inner,
    )?;
    Ok(CarrierOp::Upload {
        upload: Box::new(Upload {
            tag: req_ch.tag,
            write_sk: req_ch.write_sk,
            wire,
            carrier_url: pending.carrier_url.clone(),
        }),
        then: UploadCompletion::JoinRequest { secret_hash },
    })
}

impl Inner {
    async fn join_link(self: &Arc<Self>, link: &Invite, leave: Option<Bytes>, limit: Duration) -> Result<Bytes> {
        // Inviter and joiner are structurally bound to the exact same single rendezvous URL from the `#17.` link.
        let carrier_url = link.carrier_url();
        let secret_hash: [u8; 32] = Sha256::digest(link.secret).into();
        let invited = Invited::new(Bytes(link.by.to_vec()), link.joined, &link.secret);
        let invite_hash: [u8; 32] = invited.hash(&link.group).0.as_slice().try_into()?;

        {
            let mut st = self.lock();
            ensure!(!st.groups.contains_key(link.group.as_slice()), "this session is in that group already");
            self.join_refusals.lock().unwrap().remove(&secret_hash);
            let now_local = now();
            let now_corrected = lmk_proto::clock::correct_if_synced(now_local);
            let reusable = match st.pending_joins.get(&secret_hash).cloned() {
                Some(existing) if !existing.is_expired(now_local, now_corrected) => Some(existing),
                Some(_) => {
                    st.cancel_pending_join(&secret_hash)?;
                    None
                }
                None => None,
            };
            if reusable.is_some()
                && let Some(pw) = st.pending_welcomes.get_mut(&secret_hash)
            {
                pw.retry.rearm();
                st.joining_retry.remove(&secret_hash);
            } else {
                // Atomically create KeyPackage (if new), seal JoinRequest, and persist PendingJoin inside one savepoint
                // so invalid/low-order `invite_pk` or storage faults roll back both OpenMLS KeyPackage and SQLite cleanly.
                let (pending, op) = {
                    let sp = st.provider.begin_savepoint()?;
                    let body_res = (|| -> Result<(PendingJoin, CarrierOp)> {
                        let pending = match reusable {
                            Some(mut existing) => {
                                existing.carrier_url = carrier_url;
                                if leave.is_some() {
                                    existing.leave = leave;
                                }
                                existing
                            }
                            None => {
                                let key_package_bytes = st.session.key_package(&st.provider)?;
                                let key_package_ref = key_package_reference(&st.provider, &key_package_bytes)?;
                                let (joiner_eph_sk, joiner_eph_pk) = sf::x25519_keypair();
                                let req_ch = sf::join_req_keys(&link.group, &invite_hash);
                                let resp_ch = sf::join_resp_keys(&link.group, &invite_hash, &joiner_eph_pk);
                                PendingJoin {
                                    secret: link.secret,
                                    domain: link.domain.clone(),
                                    service_key: link.key,
                                    group: link.group,
                                    by: link.by,
                                    joined: link.joined,
                                    invite_pk: link.invite_pk,
                                    carrier_url,
                                    key_package: Bytes(key_package_bytes),
                                    key_package_ref,
                                    joiner_eph_sk: *joiner_eph_sk,
                                    joiner_eph_pk,
                                    join_req_tag: req_ch.tag,
                                    join_resp_tag: resp_ch.tag,
                                    leave,
                                    expires: now_corrected.unwrap_or(now_local).saturating_add(JOIN_PENDING_TTL_MS),
                                    created_local_ms: now(),
                                }
                            }
                        };
                        let op = seal_join_request(secret_hash, &pending)?;
                        put(&st.provider, &joining_key(&secret_hash), &pending)?;
                        Ok((pending, op))
                    })();
                    resolve_savepoint(sp, "persisting a pending join", body_res)?
                };
                st.pending_joins.insert(secret_hash, pending);
                st.joining_retry.entry(secret_hash).or_default().begin_fresh();
                st.carrier_out.push(op);
                st.carrier_out.push(CarrierOp::SyncSubscriptions);
            }
        }

        let deadline = Instant::now() + limit;
        loop {
            let notified = self.join_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.read_state().groups.contains_key(link.group.as_slice()) {
                return Ok(Bytes(link.group.to_vec()));
            }
            if let Some(reason) = self.join_refusals.lock().unwrap().remove(&secret_hash) {
                bail!("refused: {reason}");
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                bail!("timed out waiting for inviter to admit this session");
            }
            let _ = timeout(remaining, notified).await;
        }
    }

    /// Processes a pulled `SfJoinResponse` envelope for `secret_hash` on `join_resp_tag`.
    pub(crate) async fn handle_join_response(
        self: &Arc<Self>,
        secret_hash: [u8; 32],
        sender_eph_pk: [u8; 32],
        resp: SfJoinResponse,
    ) {
        let Some(pending) = self.read_state().pending_joins.get(&secret_hash).cloned() else {
            return;
        };
        match resp {
            Answer::Ok(admitted) => {
                // If this Welcome is already retained and being retried locally, avoid racing a duplicate task.
                if self.read_state().pending_welcomes.contains_key(&secret_hash) {
                    return;
                }
                match self.welcomed(admitted.clone(), &pending, secret_hash).await {
                    Ok(_) => {
                        self.join_notify.notify_waiters();
                    }
                    Err(error) if is_storage_error(&error) => {
                        tracing::warn!(
                            "local storage error joining group from Welcome (retaining Admitted for local retry, KeyPackage preserved): {error:#}"
                        );
                        // Retain the valid `Admitted` payload in `pending_welcomes` for continued capped-backoff local
                        // retry instead of dropping it and re-uploading a carrier-deduped `SfJoinRequest` (Astra M1).
                        let mut st = self.lock();
                        let mono_now = st.mono_ms();
                        if st.pending_joins.contains_key(&secret_hash) {
                            st.joining_retry.remove(&secret_hash);
                            let entry = st.pending_welcomes.entry(secret_hash).or_insert_with(|| PendingWelcome {
                                admitted,
                                retry: crate::carrier::OutboxLane::default(),
                            });
                            entry.retry.finish(false, mono_now, &WELCOME_RETRY_BACKOFF_MS);
                        }
                    }
                    Err(error) => {
                        tracing::debug!("ignoring invalid SfJoinResponse::Admitted: {error:#}");
                    }
                }
            }
            Answer::Refused { refused } => {
                // Cryptographic inviter authentication: ONLY honor Refused when sealed by the sole inviter's `invite_sk`
                // (`sender_eph_pk == pending.invite_pk`).
                if sender_eph_pk == pending.invite_pk {
                    let mut st = self.lock();
                    if let Err(error) = st.cancel_pending_join(&secret_hash) {
                        tracing::warn!("cancelling refused pending join failed: {error:#}");
                    }
                    drop(st);
                    self.join_refusals.lock().unwrap().insert(secret_hash, refused);
                    self.join_notify.notify_waiters();
                } else {
                    tracing::debug!("ignoring unauthenticated SfJoinResponse::Refused");
                }
            }
        }
    }

    /// Retries a retained `PendingWelcome` after a local SQLite storage fault (Astra M1), keeping the `Admitted`
    /// payload across arbitrarily long storage outages with capped `WELCOME_RETRY_BACKOFF_MS` backoff until
    /// `welcomed()` succeeds or `PendingJoin` expires/cancels.
    pub(crate) async fn retry_pending_welcome(self: &Arc<Self>, secret_hash: [u8; 32]) {
        if self.carrier.is_shutdown() {
            return;
        }
        let target = {
            let st = self.read_state();
            match (st.pending_joins.get(&secret_hash), st.pending_welcomes.get(&secret_hash)) {
                (Some(pending), Some(pw)) => Some((pw.admitted.clone(), pending.clone())),
                _ => None,
            }
        };
        let Some((admitted, pending)) = target else {
            let mut st = self.lock();
            st.pending_welcomes.remove(&secret_hash);
            st.quiet = true;
            return;
        };
        match self.welcomed(admitted, &pending, secret_hash).await {
            Ok(_) => {
                self.join_notify.notify_waiters();
            }
            Err(error) if is_storage_error(&error) => {
                tracing::warn!(
                    "retried local Welcome join hit storage error (keeping Admitted for next backoff): {error:#}"
                );
                let mut st = self.lock();
                let mono_now = st.mono_ms();
                if let Some(pw) = st.pending_welcomes.get_mut(&secret_hash) {
                    pw.retry.finish(false, mono_now, &WELCOME_RETRY_BACKOFF_MS);
                }
            }
            Err(error) => {
                tracing::debug!("dropping invalid retained PendingWelcome: {error:#}");
                let mut st = self.lock();
                st.pending_welcomes.remove(&secret_hash);
                st.quiet = true;
            }
        }
    }

    /// Joins the group a `PendingJoin` names from an `Admitted` response inside ONE outer SQLite savepoint
    /// (enclosing `Group::join()` KeyPackage consumption, epoch keys, first log, `node/groups`, and `node/joining/`
    /// deletion so any storage failure rolls back the consumed KeyPackage and preserves `PendingJoin`), reads the
    /// group's log to verify head BEFORE marking `initial_head_checked` / subscribing (Astra H2), and commits `merge()`.
    async fn welcomed(self: &Arc<Self>, admitted: Admitted, pending: &PendingJoin, secret_hash: [u8; 32]) -> Result<Bytes> {
        let (gid, uses_directory) = {
            let mut st = self.lock();
            if st.groups.contains_key(pending.group.as_slice()) {
                st.provider.delete(&joining_key(&secret_hash))?;
                st.pending_joins.remove(&secret_hash);
                st.joining_retry.remove(&secret_hash);
                st.pending_welcomes.remove(&secret_hash);
                st.scrub = true;
                return Ok(Bytes(pending.group.to_vec()));
            }
            let st = &mut *st;
            let admission = lmk_core::group::Admission {
                welcome: admitted.welcome.0,
                memberships: admitted.memberships,
                added: admitted.added,
                carrier: admitted.carrier,
                sig: admitted.sig.0,
            };
            let mark = st.mark();
            let mut inserted_gid: Option<Vec<u8>> = None;
            let mut added_log: Option<(Vec<u8>, Option<crate::logs::Log>)> = None;

            let sp_res = {
                let State { provider, groups, logs, .. } = st;
                let sp = provider.begin_savepoint()?;
                let body_res = (|| -> Result<Vec<u8>> {
                    let mls = Group::join(
                        provider,
                        &admitted.commit.0,
                        &admission,
                        &pending.key_package_ref,
                        &pending.group,
                        &pending.domain,
                        &pending.service_key,
                    )?;
                    let gid = mls.id().to_vec();
                    let own = mls.epoch();
                    let join_now = now();
                    let mut rec = Rec {
                        stirred: true,
                        created: join_now,
                        // Neon R6 M2 / Astra R6 M4: stamp local join time as `prev_epoch_ended_at` so no
                        // pre-Welcome `Live(A)` or `FreshCache(A)` observation can revert the Welcome's
                        // consensus carrier `B -> A` on initial `merge()` or after admin promotion.
                        prev_epoch_ended_at: join_now,
                        since: own,
                        own_epoch_state: (own, 0, 0, 0),
                        ..Rec::default()
                    };
                    rec.authors = mls
                        .memberships()
                        .iter()
                        .map(|m| crate::held::Author::new(m.key.clone(), m.joined, 0, m.joined >= own))
                        .collect();
                    // Astra H2: Start newly welcomed groups with `initial_head_checked = false` so delayed Welcomes
                    // MUST verify the current log head via `read_group()` before subscribing or delivering peer messages!
                    let g = G::new(mls, rec);
                    groups.insert(gid.clone(), g);
                    inserted_gid = Some(gid.clone());
                    let _ = crate::carrier::peer::ensure_epoch_keys_in(provider, groups, &gid)?;
                    added_log = Some(crate::logs::next_log_in(provider, groups, logs, &gid, 0, true)?);
                    let gids: Vec<Bytes> = groups.keys().map(|id| Bytes(id.clone())).collect();
                    put(provider, b"node/groups", &gids)?;
                    provider.delete(&joining_key(&secret_hash))?;
                    Ok(gid)
                })();
                resolve_savepoint(sp, "joining a group from Welcome", body_res)
            };

            let gid = match sp_res {
                Ok(gid) => gid,
                Err(err) => {
                    st.rollback_mark(mark);
                    if let Some(gid) = inserted_gid {
                        st.groups.remove(&gid);
                    }
                    if let Some((log_id, prev_log)) = added_log {
                        match prev_log {
                            Some(prev) => {
                                st.logs.insert(log_id, prev);
                            }
                            None => {
                                st.logs.remove(&log_id);
                            }
                        }
                    }
                    return Err(err);
                }
            };

            // Outer savepoint committed cleanly: publish in-memory retirement and deferred side effects.
            let uses_directory = matches!(st.effective_carrier(&gid), Some(Carrier::Directory) | None);
            st.pending_joins.remove(&secret_hash);
            st.joining_retry.remove(&secret_hash);
            st.pending_welcomes.remove(&secret_hash);
            st.scrub = true;
            if let Err(err) = st.present(&gid) {
                tracing::warn!("queuing initial intro after join failed: {err:#}");
            }
            // Drops the retired `join_resp_tag` subscription; does NOT subscribe to the group tag until
            // `read_group(&gid)` below verifies the current log head and marks `initial_head_checked = true`.
            st.carrier_out.push(CarrierOp::SyncSubscriptions);
            (gid, uses_directory)
        };
        if uses_directory {
            let inner = self.clone();
            self.spawn(async move {
                inner.refresh_directories().await;
            });
        }
        if let Err(error) = self.read_group(&gid).await {
            self.warn(Some(&gid), format!("reading the group's log: {error:#}"));
        }
        if let Err(error) = self.merge(&gid).await {
            tracing::debug!("merging this session's leaf: {error:#}");
        }
        Ok(Bytes(gid))
    }

    /// Reserves one per-minute inbound join-request slot for `(gid, invite_hash)` and binds `permit` and `req`
    /// into an [`AdmittedJoinRequest`]. Returns `None` (releasing `permit`) if `MAX_JOIN_REQUESTS_PER_MIN` has
    /// already been reached in the last 60 s.
    pub(crate) fn try_reserve_join_request_slot(
        &self,
        gid: Vec<u8>,
        invite_hash: [u8; 32],
        req: InboundJoinRequest,
        permit: OwnedSemaphorePermit,
    ) -> Option<AdmittedJoinRequest> {
        if !self.join_req_times.lock().unwrap().try_take((gid.clone(), invite_hash), self.mono.ms()) {
            drop(permit);
            return None;
        }
        Some(AdmittedJoinRequest { gid, invite_hash, req, _permit: permit })
    }

    /// Inviter-only handler for a pulled `SfJoinRequest` on `join_req_tag`.
    pub(crate) async fn handle_join_request(self: &Arc<Self>, admitted: AdmittedJoinRequest) {
        let AdmittedJoinRequest { gid, invite_hash, req, _permit } = admitted;
        let invite_sk = req.invite_sk;
        let joiner_eph_pk = req.joiner_eph_pk;
        let join = req.join.clone();
        let inflight_key = (gid.clone(), invite_hash, joiner_eph_pk);
        if !self.admitting_inflight.lock().unwrap().insert(inflight_key.clone()) {
            return;
        }
        struct InflightGuard {
            inner: Arc<Inner>,
            key: crate::AdmittingInflightKey,
        }
        impl Drop for InflightGuard {
            fn drop(&mut self) {
                if let Ok(mut set) = self.inner.admitting_inflight.lock() {
                    set.remove(&self.key);
                }
            }
        }
        let _inflight = InflightGuard { inner: self.clone(), key: inflight_key };

        let mut attempt = 0usize;
        let result = loop {
            match self.admit_sf_join(&gid, invite_hash, invite_sk, joiner_eph_pk, join.clone()).await {
                Err(AdmitError::Transient(error)) if attempt < ADMIT_TRANSIENT_RETRY_MS.len() => {
                    let wait_ms = ADMIT_TRANSIENT_RETRY_MS[attempt];
                    attempt += 1;
                    tracing::debug!(
                        "transient error handling join request for {} (retry {attempt}): {error:#}",
                        crate::hex(&gid)
                    );
                    tokio::time::sleep(Duration::from_millis(wait_ms)).await;
                    if self.carrier.is_shutdown() {
                        return;
                    }
                    let still_active = {
                        let st = self.read_state();
                        st.groups.contains_key(&gid) && st.invite_sks.contains_key(&(gid.clone(), invite_hash))
                    };
                    if !still_active {
                        return;
                    }
                }
                other => break other,
            }
        };

        let refused = match result {
            Ok(()) => return,
            Err(AdmitError::Transient(error)) => {
                tracing::debug!("transient error handling join request for {}: {error:#}", crate::hex(&gid));
                return;
            }
            Err(AdmitError::Policy(refusal)) => {
                let text = refusal.to_string();
                tracing::debug!("refused a join: {text}");
                text
            }
            Err(AdmitError::Refused(refused)) => {
                self.warn(Some(&gid), format!("refused a join: {refused}"));
                refused
            }
        };

        if !self.join_refusal_times.lock().unwrap().try_take((gid.clone(), invite_hash), self.mono.ms()) {
            tracing::debug!("rate-limiting outbound join refusal PUTs for {}", crate::hex(&gid));
            return;
        }
        let Ok(gid_arr) = <[u8; 16]>::try_from(gid.as_slice()) else { return };
        let resp_ch = sf::join_resp_keys(&gid_arr, &invite_hash, &joiner_eph_pk);
        let resp: SfJoinResponse = Answer::Refused { refused };
        let Ok(inner) = serde_json::to_vec(&resp) else { return };
        let Ok(wire) = sf::seal_v2_with_key(
            &resp_ch.tag,
            &joiner_eph_pk,
            &invite_sk,
            sf::SF_KIND_JOIN_RESPONSE,
            &inner,
        ) else {
            return;
        };
        let mut st = self.lock();
        if st.groups.get(&gid).is_some_and(|g| g.mls.posted().is_some()) {
            tracing::debug!("suppressing Refused while a commit is staged for {}", crate::hex(&gid));
            return;
        }
        let Some(carrier_url) = st
            .invite_sks
            .get(&(gid.clone(), invite_hash))
            .map(|sk| sk.carrier_url.clone())
            .or_else(|| st.groups.get(&gid).map(|g| g.mls.carrier().to_owned()))
        else {
            return;
        };
        st.carrier_out.push(CarrierOp::Upload {
            upload: Box::new(Upload {
                tag: resp_ch.tag,
                write_sk: resp_ch.write_sk,
                wire,
                carrier_url,
            }),
            then: UploadCompletion::JoinResponse { gid, admitting_epoch: None },
        });
    }

    async fn admit_sf_join(
        self: &Arc<Self>,
        expected_gid: &[u8],
        expected_hash: [u8; 32],
        invite_sk: [u8; 32],
        joiner_eph_pk: [u8; 32],
        join: Join,
    ) -> std::result::Result<(), AdmitError> {
        let Join { group, by, joined, secret, key_package, leave } = join;
        if group.0 != expected_gid {
            return Err(AdmitError::Policy(AdmitRefusal::Unknown));
        }
        let gid = group.0;
        let gid_arr: [u8; 16] = gid.as_slice().try_into().map_err(|_| AdmitError::Policy(AdmitRefusal::Unknown))?;
        let invited = Invited::new(by, joined, &secret.0);
        let hash = invited.hash(&gid);
        if hash.0.as_slice() != expected_hash.as_slice() {
            return Err(AdmitError::Policy(AdmitRefusal::Unknown));
        }

        let (rule, joiner, kp_ref, carrier_url, saved_sk_expires_local_ms, saved_sk_local_only) = {
            let st = self.read_state();
            let me = st.me();
            if invited.by.0 != me {
                return Err(AdmitError::Policy(AdmitRefusal::Unknown));
            }
            let g = st.groups.get(&gid).ok_or(AdmitError::Policy(AdmitRefusal::Unknown))?;
            let rule = g
                .rec
                .invites
                .iter()
                .find(|r| r.by == invited.by && r.joined == joined && r.hash == hash)
                .cloned()
                .ok_or(AdmitError::Policy(AdmitRefusal::Unknown))?;
            let joiner = key_package_leaf(&st.provider, &key_package.0)
                .map_err(|e| AdmitError::Refused(format!("{e:#}")))?;
            let kp_ref = key_package_reference(&st.provider, &key_package.0)
                .map_err(|e| AdmitError::Refused(format!("{e:#}")))?;
            let saved_sk = st.invite_sks.get(&(gid.clone(), expected_hash));
            let saved_sk_expires_local_ms = saved_sk.map(|sk| sk.expires_local_ms).unwrap_or(0);
            let saved_sk_local_only = saved_sk.is_some_and(|sk| sk.issued_local_only);
            let carrier_url = saved_sk
                .map(|sk| sk.carrier_url.clone())
                .unwrap_or_else(|| g.mls.carrier().to_owned());
            (rule, joiner, kp_ref, carrier_url, saved_sk_expires_local_ms, saved_sk_local_only)
        };

        let resp_ch = sf::join_resp_keys(&gid_arr, &expected_hash, &joiner_eph_pk);

        // Idempotent re-reply if this KeyPackage was already added by us (checked before and after caught_up).
        let existing = self.read_state().logged_commit(&gid, &key_package.0).map_err(AdmitError::Transient)?;
        if let Some(epoch) = existing {
            return self
                .re_reply_admitted(&gid, epoch, &resp_ch, invite_sk, joiner_eph_pk, carrier_url)
                .map_err(AdmitError::Transient);
        }
        self.caught_up(&gid).await.map_err(AdmitError::Transient)?;
        let existing = self.read_state().logged_commit(&gid, &key_package.0).map_err(AdmitError::Transient)?;
        if let Some(epoch) = existing {
            return self
                .re_reply_admitted(&gid, epoch, &resp_ch, invite_sk, joiner_eph_pk, carrier_url)
                .map_err(AdmitError::Transient);
        }

        if let Some(sig) = &leave {
            let remove = |_: &State, g: &G| {
                let left = g.mls.left(&joiner.0, &sig.0);
                Ok(g.mls
                    .members()
                    .into_iter()
                    .find(|m| m.key == joiner.0 && left)
                    .map(|m| Change { remove: vec![m.index], left: vec![sig.clone()], ..Change::default() }))
            };
            self.commit(&gid, remove).await.map_err(AdmitError::Transient)?;
        }

        {
            let st = self.read_state();
            let g = st.group(&gid).map_err(|_| AdmitError::Policy(AdmitRefusal::InviterLeft))?;
            admits(g, st.me(), &joiner, &rule, saved_sk_expires_local_ms, saved_sk_local_only).map_err(AdmitError::Policy)?;
        }

        let add = Change { add: vec![key_package.0.clone()], invite: Some(invited), ..Change::default() };
        let resp_tag = resp_ch.tag;
        let resp_write_sk_bytes = resp_ch.write_sk.to_bytes();
        let rule_for_change = rule.clone();
        let joiner_for_change = joiner.clone();
        let url_for_hook = carrier_url.clone();
        let now_local = now();
        let now_corr = corrected();
        let expires = rule.expires.max(now_corr).saturating_add(JOIN_PENDING_TTL_MS);
        let expires_local_ms = now_local
            .saturating_add(expires.saturating_sub(now_corr).max(JOIN_PENDING_TTL_MS));

        let gid_for_hook = gid.clone();
        // Stage PendingAdmission atomically inside the SAME Step transaction as `g.mls.commit()` BEFORE `append()`.
        // `SfJoinResponse::Admitted` is NEVER enqueued here — ONLY in `reading.rs::apply()` when `applied.own && admission.is_some()`.
        let commit_res = self
            .commit_with(
                &gid,
                move |st, g| {
                    admits(g, st.me(), &joiner_for_change, &rule_for_change, saved_sk_expires_local_ms, saved_sk_local_only)?;
                    Ok(Some(add.clone()))
                },
                Some(move |st: &mut State, epoch: u64| {
                    let pending = PendingAdmission {
                        epoch,
                        key_package_ref: kp_ref,
                        joiner_eph_pk,
                        invite_sk,
                        join_resp_tag: resp_tag,
                        join_resp_write_sk: resp_write_sk_bytes,
                        carrier_url: url_for_hook.clone(),
                        committed: false,
                        created_at: now(),
                        expires,
                        expires_local_ms,
                    };
                    put(&st.provider, &admitting_key(&gid_for_hook, epoch), &pending)
                }),
            )
            .await;

        match commit_res {
            Ok(Some(_)) => Ok(()),
            Ok(None) => Err(AdmitError::Transient(anyhow::anyhow!("an Add has effect"))),
            Err(error) => {
                let existing = self.read_state().logged_commit(&gid, &key_package.0).map_err(AdmitError::Transient)?;
                if let Some(epoch) = existing {
                    self.re_reply_admitted(&gid, epoch, &resp_ch, invite_sk, joiner_eph_pk, carrier_url)
                        .map_err(AdmitError::Transient)
                } else {
                    Err(classify_admit_commit_error(error))
                }
            }
        }
    }

    fn re_reply_admitted(
        &self,
        gid: &[u8],
        epoch: u64,
        resp_ch: &sf::InviteChannelKeys,
        invite_sk: [u8; 32],
        joiner_eph_pk: [u8; 32],
        carrier_url: String,
    ) -> Result<()> {
        let mut st = self.lock();
        let admitted = get::<Admitted>(&st.provider, &commit_key(gid, epoch))?.context("an Add's answer is kept")?;
        let resp: SfJoinResponse = Answer::Ok(admitted);
        let inner = serde_json::to_vec(&resp)?;
        let wire = sf::seal_v2_with_key(
            &resp_ch.tag,
            &joiner_eph_pk,
            &invite_sk,
            sf::SF_KIND_JOIN_RESPONSE,
            &inner,
        )?;
        st.carrier_out.push(CarrierOp::Upload {
            upload: Box::new(Upload {
                tag: resp_ch.tag,
                write_sk: resp_ch.write_sk.clone(),
                wire,
                carrier_url,
            }),
            then: UploadCompletion::JoinResponse { gid: gid.to_vec(), admitting_epoch: None },
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admitting_key_codec_round_trip() {
        let gid = b"grp/with/slash";
        let key = admitting_key(gid, 99);
        assert_eq!(parse_admitting_key(&key), Some((gid.to_vec(), 99)));
        assert_eq!(parse_admitting_key(b"node/admitting/short"), None);
        let empty_gid = admitting_key(b"", 99);
        assert_eq!(parse_admitting_key(&empty_gid), None);
    }

    #[test]
    fn admit_refusal_display_and_downcast_classification() {
        assert_eq!(AdmitRefusal::Unknown.to_string(), "unknown, used or expired invite");
        assert_eq!(AdmitRefusal::InviterLeft.to_string(), "its inviter left the group");
        assert_eq!(AdmitRefusal::MemberAlready.to_string(), "this session is a member already");
        assert_eq!(AdmitRefusal::ForAnother.to_string(), "this invite is for another member");
        assert_eq!(
            AdmitRefusal::NotAdmitted.to_string(),
            "the joining session's device is neither admitted nor an admin, so only an admin admits it, by an admin's invite: an admin invites it, or admits its device (`admitted add`)"
        );

        let wrapped = anyhow::Error::new(AdmitRefusal::Unknown).context("extra context must not change classification");
        assert!(matches!(classify_admit_commit_error(wrapped), AdmitError::Policy(AdmitRefusal::Unknown)));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn reenqueue_and_resume_unify_admission_disposition_and_preserve_posted() {
        use crate::test_support::TestNet;
        use lmk_core::provider::SqliteProvider;

        let net = TestNet::new();
        let url = format!("https://{}", net.domain);
        let (alice, _events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap();
        let gid_a = alice.create(net.settings()).unwrap();
        let gid_b = alice.create(net.settings()).unwrap();

        // Advance `gid_a` through epochs 0 -> 1 -> 2 -> 3 so epochs 0, 1, 2 are strictly past.
        for b in [11u8, 12, 13] {
            let dev = Bytes(SigningKey::from_bytes(&[b; 32]).verifying_key().to_bytes().to_vec());
            alice.change_settings(&gid_a.0, |s| s.admitted.push(dev.clone())).await.unwrap();
        }
        assert_eq!(alice.epoch(&gid_a.0).unwrap(), 3);

        // Stop background tasks so state assertions are deterministic.
        alice.inner.carrier.shutdown();
        let tasks: Vec<_> = alice.inner.tasks.lock().unwrap().drain(..).collect();
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }

        let (invite_sk, _invite_pk) = sf::x25519_keypair();
        let (_joiner_sk, joiner_eph_pk) = sf::x25519_keypair();
        let make_pending = |epoch: u64, committed: bool, expires: u64| PendingAdmission {
            epoch,
            key_package_ref: [epoch as u8; 32],
            joiner_eph_pk,
            invite_sk: *invite_sk,
            join_resp_tag: [0x22; 32],
            join_resp_write_sk: [0x33; 32],
            carrier_url: url.clone(),
            committed,
            created_at: 1,
            expires,
            expires_local_ms: 0,
        };

        let future = corrected().saturating_add(600_000);
        {
            let mut st = alice.inner.lock();
            // Group A, epoch 0: expired uncommitted row + stale retry entry -> must be dropped.
            put(&st.provider, &admitting_key(&gid_a.0, 0), &make_pending(0, false, 1)).unwrap();
            st.admitting_retry.entry((gid_a.0.clone(), 0)).or_default().rearm();

            // Group A, epoch 1: committed unexpired row missing `commit_key` -> must be dropped.
            put(&st.provider, &admitting_key(&gid_a.0, 1), &make_pending(1, true, future)).unwrap();
            st.admitting_retry.entry((gid_a.0.clone(), 1)).or_default().rearm();

            // Group A, epoch 2: valid committed unexpired row with `commit_key` -> must be re-enqueued.
            put(&st.provider, &admitting_key(&gid_a.0, 2), &make_pending(2, true, future)).unwrap();
            let admitted = Admitted {
                commit: Bytes(b"commit".to_vec()),
                welcome: Bytes(b"welcome".to_vec()),
                memberships: Vec::new(),
                added: Vec::new(),
                carrier: url.clone(),
                sig: Bytes(vec![0; 64]),
            };
            put(&st.provider, &commit_key(&gid_a.0, 2), &admitted).unwrap();

            // Group B, epoch 0: live `posted()` commit -> row MUST survive even though `expires == 1` (F23).
            let State { provider, session, groups, .. } = &mut *st;
            groups
                .get_mut(&gid_b.0)
                .unwrap()
                .mls
                .commit(provider, session, Change { carrier: url.clone(), ..Change::default() })
                .unwrap();
            assert!(st.group(&gid_b.0).unwrap().mls.posted().is_some());
            put(&st.provider, &admitting_key(&gid_b.0, 0), &make_pending(0, false, 1)).unwrap();

            st.scrub = false;
            st.carrier_out.clear();
            st.reenqueue_admission_outbox_for_url(&url).unwrap();

            assert!(st.provider.get(&admitting_key(&gid_a.0, 0)).unwrap().is_none(), "expired row must be dropped");
            assert!(!st.admitting_retry.contains_key(&(gid_a.0.clone(), 0)));
            assert!(
                st.provider.get(&admitting_key(&gid_a.0, 1)).unwrap().is_none(),
                "committed row missing commit_key must be dropped"
            );
            assert!(!st.admitting_retry.contains_key(&(gid_a.0.clone(), 1)));
            assert!(
                st.provider.get(&admitting_key(&gid_a.0, 2)).unwrap().is_some(),
                "valid committed row must remain until upload succeeds"
            );
            assert!(
                st.admitting_retry.get(&(gid_a.0.clone(), 2)).is_some_and(|r| r.is_in_flight()),
                "valid committed row must be re-enqueued"
            );
            assert_eq!(st.carrier_out.len(), 1);
            assert!(
                st.provider.get(&admitting_key(&gid_b.0, 0)).unwrap().is_some(),
                "F23: live posted() admission row must never be dropped"
            );
            assert!(st.scrub, "dropping expired/broken rows must mark scrub = true");

            // Also verify `resume_committed_admissions` drops stale retry entries on unexpired uncommitted rows.
            put(&st.provider, &admitting_key(&gid_a.0, 3), &make_pending(3, false, future)).unwrap();
            st.admitting_retry.entry((gid_a.0.clone(), 3)).or_default().rearm();
            st.resume_committed_admissions().unwrap();
            assert!(
                st.provider.get(&admitting_key(&gid_a.0, 3)).unwrap().is_some(),
                "unexpired uncommitted row must remain on disk"
            );
            assert!(
                !st.admitting_retry.contains_key(&(gid_a.0.clone(), 3)),
                "resume_committed_admissions must drop stale retry entry for uncommitted row"
            );
            assert!(
                st.provider.get(&admitting_key(&gid_b.0, 0)).unwrap().is_some(),
                "F23: resume_committed_admissions must preserve live posted() row"
            );
        }

        alice.shutdown().await.unwrap();
    }

    /// Round 2 Astra H3: If SQLite fails on `b"node/groups"` inside `welcomed()` AFTER `Group::join()` ran,
    /// the outer savepoint rolls back the consumed KeyPackage AND preserves `PendingJoin` so retrying succeeds!
    #[tokio::test(flavor = "multi_thread")]
    async fn r2_astra_h3_welcomed_storage_failure_preserves_key_package_and_retries() {
        use crate::test_support::TestNet;
        use lmk_core::provider::SqliteProvider;

        let dir = tempfile::tempdir().unwrap();
        let bob_db = dir.path().join("bob.db");
        let net = TestNet::new();
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
        let bob = Node::start(SqliteProvider::open(&bob_db).unwrap(), net.config(2)).await.unwrap().0;

        let gid = alice.create(net.settings()).unwrap();
        let invite = alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap();

        // Inject a SQLite abort on `b"node/groups"` BEFORE Bob receives Admitted -> `welcomed()` runs `Group::join()`
        // and then hits the trigger on `put(b"node/groups", ...)`, rolling back the entire outer savepoint!
        let trigger_conn = rusqlite::Connection::open(&bob_db).unwrap();
        trigger_conn
            .execute_batch(
                "CREATE TRIGGER fail_bob_node_groups
                 BEFORE INSERT ON lmk
                 WHEN NEW.key = X'6e6f64652f67726f757073'
                 BEGIN
                     SELECT RAISE(ABORT, 'injected welcomed node/groups failure');
                 END;",
            )
            .unwrap();

        // Start `bob.join()` in background while Alice admits Bob; Bob's first `welcomed()` attempt hits our trigger!
        let bob_join = {
            let bob_clone = bob.clone();
            let inv = invite.clone();
            tokio::spawn(async move { bob_clone.join(&inv, None).await })
        };

        // Wait until Alice has actually committed Bob into the group AND uploaded `Admitted`, and Bob attempted
        // `welcomed()` (hitting our trigger while keeping `PendingJoin` intact and `bob.groups()` empty!).
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                if alice.members(&gid.0).unwrap().len() == 2 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("Alice must admit Bob");
        // Give Bob's watcher time to receive `Admitted` and hit the `node/groups` trigger.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(bob.groups().is_empty(), "Astra H3: Bob must not register group while node/groups fails");
        assert!(
            !bob.inner.read_state().pending_joins.is_empty(),
            "Astra H3: PendingJoin must remain intact on storage error"
        );
        // Verify KeyPackage was NOT consumed in SQLite (still present in `openmls_key_packages`).
        let kp_count: i64 = trigger_conn
            .query_row("SELECT count(*) FROM openmls_key_packages", [], |r| r.get(0))
            .unwrap();
        assert!(kp_count >= 1, "Astra H3: KeyPackage must NOT be consumed after welcomed() rollback");

        // Drop the trigger -> Bob's retry (re-pulling/re-watching the same Admitted response) MUST succeed using
        // the preserved KeyPackage!
        trigger_conn.execute_batch("DROP TRIGGER fail_bob_node_groups;").unwrap();
        drop(trigger_conn);

        let joined_gid = tokio::time::timeout(std::time::Duration::from_secs(15), bob_join)
            .await
            .expect("Astra H3: Bob join must complete cleanly after storage recovers")
            .unwrap()
            .unwrap();
        assert_eq!(joined_gid, gid);
        assert!(bob.groups().contains(&gid));
        assert!(bob.inner.read_state().pending_joins.is_empty());

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }

    /// Round 3 Opus L13a: `cancel_pending_join` MUST propagate OpenMLS `delete_key_package` errors and roll back
    /// atomically instead of silently discarding the error and dropping `pending_joins` / `node/joining/`.
    #[tokio::test(flavor = "multi_thread")]
    async fn r3_opus_l13a_cancel_pending_join_propagates_key_package_delete_error() {
        use lmk_core::provider::SqliteProvider;
        use crate::test_support::TestNet;

        let dir = tempfile::tempdir().unwrap();
        let bob_db = dir.path().join("bob.db");
        let net = TestNet::new();
        let (bob, _) = Node::start(SqliteProvider::open(&bob_db).unwrap(), net.config(2)).await.unwrap();

        // Seed a genuine OpenMLS KeyPackage + matching `PendingJoin`.
        let secret_hash = [0x5Au8; 32];
        {
            let mut st = bob.inner.lock();
            let kp = st.session.key_package(&st.provider).unwrap();
            let kp_ref = key_package_reference(&st.provider, &kp).unwrap();
            let pj = PendingJoin {
                secret: [0x11; 16],
                domain: net.domain.clone(),
                service_key: [0x22; 32],
                group: [0x33; 16],
                by: [0x44; 32],
                joined: 0,
                invite_pk: [0x55; 32],
                carrier_url: format!("https://{}", net.domain),
                key_package: Bytes(kp),
                key_package_ref: kp_ref,
                joiner_eph_sk: [0x66; 32],
                joiner_eph_pk: [0x77; 32],
                join_req_tag: [0x88; 32],
                join_resp_tag: [0x99; 32],
                leave: None,
                expires: corrected() + 60_000,
                created_local_ms: now(),
            };
            put(&st.provider, &joining_key(&secret_hash), &pj).unwrap();
            st.pending_joins.insert(secret_hash, pj);
        }

        let conn = rusqlite::Connection::open(&bob_db).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER fail_kp_delete BEFORE DELETE ON openmls_key_packages
             BEGIN
                 SELECT RAISE(ABORT, 'injected key_package delete failure');
             END;",
        )
        .unwrap();

        {
            let mut st = bob.inner.lock();
            let err = st.cancel_pending_join(&secret_hash).unwrap_err();
            assert!(
                format!("{err:#}").contains("injected key_package delete failure"),
                "Opus L13a: cancel_pending_join must propagate delete_key_package error, got: {err:#}"
            );
            assert!(
                st.pending_joins.contains_key(&secret_hash),
                "Opus L13a: PendingJoin must remain in memory after rollback"
            );
            assert!(
                st.provider.get(&joining_key(&secret_hash)).unwrap().is_some(),
                "Opus L13a: node/joining/ row must remain in SQLite after rollback"
            );
        }

        conn.execute_batch("DROP TRIGGER fail_kp_delete;").unwrap();
        drop(conn);

        {
            let mut st = bob.inner.lock();
            st.cancel_pending_join(&secret_hash).unwrap();
            assert!(!st.pending_joins.contains_key(&secret_hash));
            assert!(st.provider.get(&joining_key(&secret_hash)).unwrap().is_none());
        }

        bob.shutdown().await.unwrap();
    }

    /// Round 3 Astra H2 (Path 3): A delayed Welcome MUST start with `initial_head_checked = false` so the joiner
    /// verifies the current log head via `read_group()` BEFORE subscribing to the carrier tag or delivering peer
    /// messages above a winning removal's `final_seq`!
    #[tokio::test(flavor = "multi_thread")]
    async fn r3_astra_h2_delayed_welcome_gated_on_initial_head_check() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use lmk_core::provider::SqliteProvider;
        use crate::test_support::TestNet;

        let net = TestNet::new();
        let (alice, _) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap();

        // Bob's Plane 1 `post` is controllable so we prevent Bob from seeing his removal while keeping his outbox alive.
        let block_bob_p1 = Arc::new(AtomicBool::new(false));
        let mut bob_cfg = net.config(2);
        {
            let base_post = net.post();
            let block_cl = block_bob_p1.clone();
            bob_cfg.post = Arc::new(move |domain, route, body| {
                let base = base_post.clone();
                let blocked = block_cl.load(Ordering::SeqCst);
                Box::pin(async move {
                    if blocked {
                        anyhow::bail!("simulated Plane 1 block for Bob");
                    }
                    base(domain, route, body).await
                })
            });
        }
        let (bob, _) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), bob_cfg).await.unwrap();

        // Carol's Plane 1 `post` is controllable so we simulate a delayed Welcome arriving before Carol can read
        // the current log head!
        let block_carol_p1 = Arc::new(AtomicBool::new(true));
        let base_post = net.post();
        let block_cl = block_carol_p1.clone();
        let mut carol_cfg = net.config(3);
        carol_cfg.post = Arc::new(move |domain, route, body| {
            let base = base_post.clone();
            let blocked = block_cl.load(Ordering::SeqCst);
            Box::pin(async move {
                if blocked {
                    anyhow::bail!("simulated Plane 1 delay for Carol");
                }
                base(domain, route, body).await
            })
        });
        let (carol, _) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), carol_cfg).await.unwrap();

        let gid = alice.create(net.settings()).unwrap();
        bob.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.caught_up(&gid.0).await.unwrap();
        bob.caught_up(&gid.0).await.unwrap();

        // Carol joins while Plane 1 is blocked for Carol -> Alice admits Carol, Bob sends seq 1, Alice removes Bob
        // (`final_seq = 1`), and Bob (paused before learning removal) sends excluded seq 2!
        let invite_carol = alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap();
        let carol_join = {
            let c = carol.clone();
            let inv = invite_carol.clone();
            tokio::spawn(async move { c.join(&inv, None).await })
        };
        tokio::time::timeout(Duration::from_secs(10), async {
            while !carol.groups().contains(&gid) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("Carol must receive Welcome and register group");
        let _ = carol_join.await.unwrap().unwrap();

        // Immediately after delayed Welcome while Plane 1 is still unreachable: `initial_head_checked` MUST be `false`!
        assert!(
            !carol.inner.read_state().group(&gid.0).unwrap().initial_head_checked,
            "Astra H2: newly welcomed group MUST stay initial_head_checked = false until read_group verifies log head"
        );

        // Bob sends seq 1, Alice delivers seq 1 and removes Bob (`final_seq = 1`), then Bob sends excluded seq 2!
        alice.caught_up(&gid.0).await.unwrap();
        bob.caught_up(&gid.0).await.unwrap();
        let bob_key = bob.key();
        let id1 = bob
            .send(&gid.0, &serde_json::json!({ "type": "message", "content": "bob-seq-1-allowed" }), None)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !alice.messages(&gid.0).unwrap().iter().any(|m| m.id == id1) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("Alice must receive Bob seq 1");
        block_bob_p1.store(true, Ordering::SeqCst);
        assert!(alice.remove(&gid.0, std::slice::from_ref(&bob_key)).await.unwrap());
        let id2 = {
            let mut st = bob.inner.lock();
            bob.inner
                .send_from_duties(
                    &mut st,
                    &gid.0,
                    &serde_json::json!({ "type": "message", "content": "bob-seq-2-excluded" }),
                )
                .unwrap()
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            while !bob.only_here(&gid.0).unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();

        // While Carol's Plane 1 is blocked, Carol MUST NOT subscribe to the tag or deliver Bob's seq 2!
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(
            !carol.messages(&gid.0).unwrap().iter().any(|m| m.id == id2),
            "Astra H2: delayed Welcome must NOT pull/deliver messages before verifying current log head"
        );

        // Unblock Carol's Plane 1 and catch up -> Carol applies the removal (`final_seq = 1`), sets
        // `initial_head_checked = true`, and NEVER delivers Bob's excluded seq 2!
        block_carol_p1.store(false, Ordering::SeqCst);
        carol.caught_up(&gid.0).await.unwrap();
        assert!(carol.inner.read_state().group(&gid.0).unwrap().initial_head_checked);
        assert!(
            !carol.messages(&gid.0).unwrap().iter().any(|m| m.id == id2),
            "Astra H2: delayed Welcome must NEVER deliver Bob's excluded seq 2 (> final_seq = 1)"
        );

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
        carol.shutdown().await.unwrap();
    }

    /// Round 3 Astra M1: When `welcomed()` hits a local SQLite storage fault lasting BEYOND the initial retry
    /// window, `handle_join_response` MUST retain the received `Admitted` payload in `pending_welcomes` for
    /// continued local retry without dropping it or re-uploading a carrier-deduped `SfJoinRequest`, and completing
    /// once the storage fault clears!
    #[tokio::test(flavor = "multi_thread")]
    async fn r3_astra_m1_welcome_retained_across_long_storage_fault_without_reupload() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use lmk_carrier::{BoxFuture, CarrierError, Cursor, EnvelopeCarrier, PullPage, WatchResult};
        use lmk_core::provider::SqliteProvider;
        use crate::test_support::TestNet;

        #[derive(Clone)]
        struct CountingCarrier {
            inner: lmk_carrier::MemoryCarrier,
            puts: Arc<AtomicUsize>,
        }
        impl EnvelopeCarrier for CountingCarrier {
            fn put_signed<'a>(
                &'a self,
                tag: &'a [u8; 32],
                write_pk: &'a [u8; 32],
                put_sig: &'a [u8; 64],
                wire: Vec<u8>,
            ) -> BoxFuture<'a, Result<Option<String>, CarrierError>> {
                self.puts.fetch_add(1, Ordering::SeqCst);
                self.inner.put_signed(tag, write_pk, put_sig, wire)
            }
            fn pull<'a>(
                &'a self,
                tag: &'a [u8; 32],
                cursor: &'a Cursor,
                limit: usize,
            ) -> BoxFuture<'a, Result<PullPage, CarrierError>> {
                self.inner.pull(tag, cursor, limit)
            }
            fn watch<'a>(
                &'a self,
                tags: &'a [([u8; 32], Cursor)],
                timeout: Duration,
            ) -> BoxFuture<'a, Result<WatchResult, CarrierError>> {
                self.inner.watch(tags, timeout)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let bob_db = dir.path().join("bob-m1.db");
        let net = TestNet::new();
        let bob_puts = Arc::new(AtomicUsize::new(0));
        let counting = CountingCarrier { inner: net.carrier.clone(), puts: bob_puts.clone() };
        let mut bob_cfg = net.config(2);
        let c_cl = counting.clone();
        bob_cfg.carriers = Arc::new(move |_| Ok(Arc::new(c_cl.clone())));

        let (alice, _) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap();
        let (bob, _) = Node::start(SqliteProvider::open(&bob_db).unwrap(), bob_cfg).await.unwrap();

        let gid = alice.create(net.settings()).unwrap();
        let invite = alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap();

        let trigger_conn = rusqlite::Connection::open(&bob_db).unwrap();
        trigger_conn
            .execute_batch(
                "CREATE TRIGGER fail_bob_m1_groups
                 BEFORE INSERT ON lmk
                 WHEN NEW.key = X'6e6f64652f67726f757073'
                 BEGIN
                     SELECT RAISE(ABORT, 'injected persistent storage fault');
                 END;",
            )
            .unwrap();

        let bob_join = {
            let b = bob.clone();
            let inv = invite.clone();
            tokio::spawn(async move { b.join(&inv, None).await })
        };

        // Wait until Bob receives `Admitted`, hits the storage fault, and retains it in `pending_welcomes`!
        let secret_hash = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some(&h) = bob.inner.read_state().pending_welcomes.keys().next() {
                    return h;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("Astra M1: Bob must retain Admitted in pending_welcomes on storage fault");

        // Record Bob's PUT count now and verify `joining_retry` was disarmed (no re-uploading deduped JoinRequest!).
        assert!(
            !bob.inner.read_state().joining_retry.contains_key(&secret_hash),
            "Astra M1: joining_retry must stop re-uploading deduped SfJoinRequest once Admitted is retained"
        );
        let puts_after_admit = bob_puts.load(Ordering::SeqCst);

        // Drive 7 consecutive failed local retries (exceeding the old 5-step / 18.5s retry window!) while fault persists!
        for _ in 0..7 {
            bob.inner.retry_pending_welcome(secret_hash).await;
        }
        assert!(
            bob.inner.read_state().pending_welcomes.contains_key(&secret_hash),
            "Astra M1: retained Admitted MUST survive past the initial 5-step window while PendingJoin is live"
        );
        assert_eq!(
            bob_puts.load(Ordering::SeqCst),
            puts_after_admit,
            "Astra M1: local Welcome retries must perform ZERO redundant SfJoinRequest PUTs"
        );

        // Now clear the long-lived storage fault and drive one local retry -> MUST succeed cleanly!
        trigger_conn.execute_batch("DROP TRIGGER fail_bob_m1_groups;").unwrap();
        drop(trigger_conn);
        bob.inner.retry_pending_welcome(secret_hash).await;

        let joined_gid = tokio::time::timeout(Duration::from_secs(10), bob_join)
            .await
            .expect("Astra M1: bob.join must complete cleanly once storage fault clears")
            .unwrap()
            .unwrap();
        assert_eq!(joined_gid, gid);
        assert!(bob.groups().contains(&gid));
        assert!(bob.inner.read_state().pending_welcomes.is_empty());
        assert!(bob.inner.read_state().pending_joins.is_empty());

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }

    /// Round 6 Astra M3: A `PendingJoin` created under a `-5 min` corrected clock offset with 3 minutes left on its
    /// 24-hour lifetime (`expires < local_now`, `created_local_ms + 24h > local_now`) MUST survive restart with zero
    /// clock offset through `sweep_expired_joins()` and `resume_pending_joins()`, preserving its private KeyPackage!
    #[tokio::test(flavor = "multi_thread")]
    async fn r6_astra_m3_pending_join_restart_with_negative_clock_offset_preserved() {
        use lmk_core::provider::SqliteProvider;
        use crate::test_support::TestNet;

        struct ResetClockOffset;
        impl Drop for ResetClockOffset {
            fn drop(&mut self) {
                let t = now();
                lmk_proto::clock::heard(t, t, t);
            }
        }
        let _reset = ResetClockOffset;

        let net = TestNet::new();
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
        let t_local = now();
        // Zero clock offset on restart (`corrected() == now()`).
        lmk_proto::clock::heard(t_local, t_local, t_local);

        let secret_hash = [0x91u8; 32];
        let kp_bytes = {
            let st = bob.inner.read_state();
            st.session.key_package(&st.provider).unwrap()
        };
        let kp_ref = key_package_reference(&bob.inner.read_state().provider, &kp_bytes).unwrap();
        let pj = PendingJoin {
            secret: [0x11; 16],
            domain: net.domain.clone(),
            service_key: [0x22; 32],
            group: [0x33; 16],
            by: [0x44; 32],
            joined: 0,
            invite_pk: [0x55; 32],
            carrier_url: format!("https://{}", net.domain),
            key_package: Bytes(kp_bytes),
            key_package_ref: kp_ref,
            joiner_eph_sk: [0x66; 32],
            joiner_eph_pk: [0x77; 32],
            join_req_tag: [0x88; 32],
            join_resp_tag: [0x99; 32],
            leave: None,
            // Created under `-5 min` offset with 3 min left: `expires = t_local - 2 min` (PAST zero-offset clock!),
            // while `created_local_ms = t_local - 24h + 3 min` (3 min remaining locally!).
            expires: t_local.saturating_sub(120_000),
            created_local_ms: t_local.saturating_sub(JOIN_PENDING_TTL_MS - 180_000),
        };
        {
            let mut st = bob.inner.lock();
            put(&st.provider, &joining_key(&secret_hash), &pj).unwrap();
            st.pending_joins.insert(secret_hash, pj.clone());
            st.sweep_expired_joins().unwrap();
            assert!(
                st.pending_joins.contains_key(&secret_hash),
                "Astra R6 M3: sweep_expired_joins must use created_local_ms and preserve unexpired PendingJoin"
            );
            st.resume_pending_joins().unwrap();
            assert!(
                st.pending_joins.contains_key(&secret_hash),
                "Astra R6 M3: resume_pending_joins must use created_local_ms and preserve unexpired PendingJoin"
            );
            assert!(st.provider.get(&joining_key(&secret_hash)).unwrap().is_some());

            // Once `created_local_ms` is actually >= 24h old, sweep cancels and deletes it cleanly!
            st.pending_joins.get_mut(&secret_hash).unwrap().created_local_ms =
                t_local.saturating_sub(JOIN_PENDING_TTL_MS + 1_000);
            st.sweep_expired_joins().unwrap();
            assert!(
                !st.pending_joins.contains_key(&secret_hash),
                "genuinely expired PendingJoin (> 24h local) must be swept cleanly"
            );
            assert!(st.provider.get(&joining_key(&secret_hash)).unwrap().is_none());
        }

        bob.shutdown().await.unwrap();
    }

    /// Round 7 Astra M3: A legacy protocol-17 `PendingJoin` (`created_local_ms == 0`) created under a negative
    /// membership clock offset MUST NOT be cancelled or have its private KeyPackage destroyed on cold owner startup
    /// before the first membership response syncs the clock (`!clock::is_synced()`).
    #[tokio::test(flavor = "multi_thread")]
    async fn r7_astra_m3_legacy_pending_join_preserved_when_clock_unsynced() {
        use lmk_core::provider::SqliteProvider;
        use crate::test_support::TestNet;

        let net = TestNet::new();
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
        let t_local = now();
        let secret_hash = [0x92u8; 32];
        let kp_bytes = {
            let st = bob.inner.read_state();
            st.session.key_package(&st.provider).unwrap()
        };
        let kp_ref = key_package_reference(&bob.inner.read_state().provider, &kp_bytes).unwrap();
        let legacy_pj = PendingJoin {
            secret: [0x12; 16],
            domain: net.domain.clone(),
            service_key: [0x23; 32],
            group: [0x34; 16],
            by: [0x45; 32],
            joined: 0,
            invite_pk: [0x56; 32],
            carrier_url: format!("https://{}", net.domain),
            key_package: Bytes(kp_bytes),
            key_package_ref: kp_ref,
            joiner_eph_sk: [0x67; 32],
            joiner_eph_pk: [0x78; 32],
            join_req_tag: [0x89; 32],
            join_resp_tag: [0x9a; 32],
            leave: None,
            // Created under `-5 min` corrected offset with 3 min left: `expires = t_local - 2 min` (past zero-offset!).
            expires: t_local.saturating_sub(120_000),
            created_local_ms: 0,
        };

        // 1. Direct unit checks (deterministic even in single-process `cargo test`, using atomic Option<u64> — Astra R8 M4).
        assert!(
            !legacy_pj.is_expired(t_local, None),
            "Astra R7 M3 / R8 M4: unsynced clock (None) must NOT expire a legacy PendingJoin within MAX_OFFSET"
        );
        assert!(
            !legacy_pj.is_expired(t_local, Some(t_local.saturating_sub(300_000))),
            "synced clock with true -5 min offset must keep live legacy join"
        );
        assert!(
            legacy_pj.is_expired(t_local, Some(t_local)),
            "synced clock genuinely past expires must expire legacy join"
        );
        assert!(
            legacy_pj.is_expired(legacy_pj.expires.saturating_add(lmk_proto::clock::MAX_OFFSET), None),
            "legacy join past expires + MAX_OFFSET expires even if clock never syncs"
        );

        // 2. End-to-end owner cold-restart check (in fresh nextest process where `corrected_if_synced().is_none()`).
        if lmk_proto::clock::corrected_if_synced().is_none() {
            let mut st = bob.inner.lock();
            put(&st.provider, &joining_key(&secret_hash), &legacy_pj).unwrap();
            st.pending_joins.insert(secret_hash, legacy_pj.clone());
            st.sweep_expired_joins().unwrap();
            assert!(
                st.pending_joins.contains_key(&secret_hash),
                "Astra R7 M3: cold-start sweep_expired_joins before clock sync must preserve legacy PendingJoin"
            );
            st.resume_pending_joins().unwrap();
            assert!(
                st.pending_joins.contains_key(&secret_hash),
                "Astra R7 M3: cold-start resume_pending_joins before clock sync must preserve legacy PendingJoin"
            );
            assert!(
                st.provider.get(&joining_key(&secret_hash)).unwrap().is_some(),
                "Astra R7 M3: legacy PendingJoin row and KeyPackage must survive unsynced cold start"
            );
            assert!(
                legacy_pj.next_expiry_local(t_local, None) > t_local + 60_000,
                "unsynced legacy PendingJoin must not hot-spin next_poll at t_local"
            );
        }

        bob.shutdown().await.unwrap();
    }

    /// Round 8 Astra M5: Cold-start expiry sweeps on the inviter BEFORE the first membership response syncs the
    /// clock MUST preserve BOTH live `SavedInviteSk` (even when service clock is 5 min behind local time and only
    /// 3 min of validity remain) AND live committed `PendingAdmission` rows awaiting Welcome upload!
    #[tokio::test(flavor = "multi_thread")]
    async fn r8_astra_m5_cold_start_unsynced_preserves_inviter_saved_sk_and_pending_admission() {
        use crate::test_support::TestNet;
        use lmk_core::provider::SqliteProvider;

        let net = TestNet::new();
        let url = format!("https://{}", net.domain);
        // Block Plane 1 on Alice so background `heads_safety_loop` cannot race and sync `clock::READING` before the
        // unsynced cold-start sweep assertions run.
        let mut alice_cfg = net.config(1);
        alice_cfg.post = Arc::new(|_, _, _| Box::pin(async { anyhow::bail!("simulated unsynced cold start") }));
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), alice_cfg).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();
        let t_local = now();

        // Simulate invite created with service 5 min behind local time (`offset = -5 min`), 3 min validity left + 1 min
        // refusal grace -> `expires = t_local - 1 min` (past zero-offset!), while `expires_local_ms = t_local + 4 min`!
        let current_sk = SavedInviteSk {
            sk: [0x11; 32],
            pk: [0x22; 32],
            carrier_url: url.clone(),
            expires: t_local.saturating_sub(60_000),
            expires_local_ms: t_local.saturating_add(240_000),
            issued_local_only: false,
        };
        let legacy_sk = SavedInviteSk {
            sk: [0x33; 32],
            pk: [0x44; 32],
            carrier_url: url.clone(),
            expires: t_local.saturating_sub(60_000),
            expires_local_ms: 0,
            issued_local_only: false,
        };
        assert!(!current_sk.is_expired(t_local, None), "current SavedInviteSk uses local deadline on unsynced cold start");
        assert!(
            !current_sk.is_expired(t_local, Some(t_local.saturating_sub(300_000))),
            "current SavedInviteSk survives synced -5m offset"
        );
        assert!(
            current_sk.is_expired(t_local, Some(t_local)),
            "current SavedInviteSk honors synced clock once synced past expires"
        );
        assert!(current_sk.is_expired(t_local + 240_000, None), "current SavedInviteSk expires at local deadline");
        assert!(!legacy_sk.is_expired(t_local, None), "legacy SavedInviteSk survives unsynced cold start");
        assert!(
            !legacy_sk.is_expired(t_local, Some(t_local.saturating_sub(300_000))),
            "legacy SavedInviteSk survives synced -5m offset"
        );
        assert!(legacy_sk.is_expired(t_local, Some(t_local)), "legacy SavedInviteSk expires once synced past expires");

        let current_pa = PendingAdmission {
            epoch: 0,
            key_package_ref: [0x55; 32],
            joiner_eph_pk: [0x66; 32],
            invite_sk: [0x77; 32],
            join_resp_tag: [0x88; 32],
            join_resp_write_sk: [0x99; 32],
            carrier_url: url.clone(),
            committed: true,
            created_at: t_local.saturating_sub(60_000),
            expires: t_local.saturating_sub(60_000),
            expires_local_ms: t_local.saturating_add(240_000),
        };
        let mut legacy_pa = current_pa.clone();
        legacy_pa.expires_local_ms = 0;
        assert!(!current_pa.is_expired(t_local, None));
        assert!(current_pa.is_expired(t_local + 240_000, None));
        assert!(!legacy_pa.is_expired(t_local, None));
        assert!(legacy_pa.is_expired(t_local, Some(t_local)));

        // End-to-end cold-start sweep check when this process has not yet synced its clock.
        if lmk_proto::clock::corrected_if_synced().is_none() {
            let mut st = alice.inner.lock();
            let h1 = [0xaa; 32];
            let h2 = [0xbb; 32];
            put(&st.provider, &invite_sk_key(&gid.0, &h1), &current_sk).unwrap();
            put(&st.provider, &invite_sk_key(&gid.0, &h2), &legacy_sk).unwrap();
            st.invite_sks.insert((gid.0.clone(), h1), current_sk.clone());
            st.invite_sks.insert((gid.0.clone(), h2), legacy_sk.clone());
            st.sweep_expired_invite_sks().unwrap();
            assert!(
                st.invite_sks.contains_key(&(gid.0.clone(), h1))
                    && st.invite_sks.contains_key(&(gid.0.clone(), h2)),
                "Astra R8 M5: unsynced sweep_expired_invite_sks must preserve both current and legacy SavedInviteSk"
            );
            assert!(
                current_sk.next_expiry_local(t_local, None) >= t_local + 240_000
                    && legacy_sk.next_expiry_local(t_local, None) > t_local + 60_000,
                "unsynced SavedInviteSk must not hot-spin next_poll"
            );

            // Also verify committed PendingAdmission survives `resume_committed_admissions()` while unsynced!
            let admitted = Admitted {
                commit: Bytes(b"c".to_vec()),
                welcome: Bytes(b"w".to_vec()),
                memberships: Vec::new(),
                added: Vec::new(),
                carrier: url.clone(),
                sig: Bytes(vec![0; 64]),
            };
            put(&st.provider, &commit_key(&gid.0, 0), &admitted).unwrap();
            put(&st.provider, &admitting_key(&gid.0, 0), &current_pa).unwrap();
            st.resume_committed_admissions().unwrap();
            assert!(
                st.provider.get(&admitting_key(&gid.0, 0)).unwrap().is_some(),
                "Astra R8 M5: unsynced resume_committed_admissions must preserve live PendingAdmission"
            );
            put(&st.provider, &admitting_key(&gid.0, 0), &legacy_pa).unwrap();
            st.resume_committed_admissions().unwrap();
            assert!(
                st.provider.get(&admitting_key(&gid.0, 0)).unwrap().is_some(),
                "Astra R8 M5: unsynced resume_committed_admissions must preserve legacy PendingAdmission"
            );
        }

        alice.shutdown().await.unwrap();
    }

    /// Round 9 Astra M4 + Neon L1: On a cold-started inviter whose home clock has not synced yet (e.g. a foreign-service
    /// group with home clock 5 min behind local time and 3 min of validity left), `admits()` MUST honor the local invite
    /// deadline instead of issuing a false authenticated expiry refusal, MUST still refuse once the local deadline passes
    /// inside the refusal grace window, and `duties::pass` MUST schedule `invite_sk_expire` using `next_expiry_local`
    /// without clamping to `now_local`!
    #[tokio::test(flavor = "multi_thread")]
    async fn r9_astra_m4_admits_unsynced_cold_start_and_duties_timer() {
        use crate::test_support::TestNet;
        use lmk_core::provider::SqliteProvider;

        let t_local = now();
        let rule_expires = t_local.saturating_sub(120_000); // looks 2 min expired under zero-offset
        let live_local_sk_exp = t_local.saturating_add(180_000).saturating_add(INVITE_SK_REFUSAL_GRACE_MS);
        let expired_local_sk_exp = t_local.saturating_add(INVITE_SK_REFUSAL_GRACE_MS).saturating_sub(1_000);

        // Unit truth table for `rule_expired`:
        assert!(
            !rule_expired(rule_expires, live_local_sk_exp, false, t_local, None),
            "Astra R9 M4: unsynced current invite with 3 min local validity left must not be treated as expired"
        );
        assert!(
            rule_expired(rule_expires, expired_local_sk_exp, false, t_local, None),
            "current invite past local validity (inside 60s refusal grace) must still be refused"
        );
        assert!(
            !rule_expired(rule_expires, 0, false, t_local, None),
            "Astra R9 M4: unsynced legacy invite within MAX_OFFSET must not receive a false expiry refusal"
        );
        assert!(
            !rule_expired(rule_expires, 0, false, t_local, Some(t_local.saturating_sub(300_000))),
            "legacy invite with synced -5m offset must still be valid"
        );
        assert!(
            rule_expired(rule_expires, 0, false, t_local, Some(t_local)),
            "legacy invite synced past rule.expires must be refused"
        );

        let net = TestNet::new();
        let url = format!("https://{}", net.domain);
        // Block Plane 1 on Alice so background `heads_safety_loop` cannot race and sync `clock::READING` before we
        // test the unsynced cold-start `admits()` and `duties::pass` behavior.
        let mut alice_cfg = net.config(1);
        alice_cfg.post = Arc::new(|_, _, _| Box::pin(async { anyhow::bail!("simulated unsynced cold start") }));
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), alice_cfg).await.unwrap().0;
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();

        let (bob_key, bob_leaf) = {
            let st = bob.inner.read_state();
            (st.me().to_vec(), st.session.leaf.clone())
        };
        let rule = {
            let st = alice.inner.read_state();
            let me = st.me().to_vec();
            let g = st.group(&gid.0).unwrap();
            let joined = g.mls.joined(&me).unwrap();
            Rule {
                hash: Bytes(vec![0x77; 32]),
                expires: rule_expires,
                by: Bytes(me),
                joined,
                to: None,
            }
        };

        // Call `admits()` directly: live local deadline passes, expired local deadline refuses with `Unknown`.
        {
            let st = alice.inner.read_state();
            let g = st.group(&gid.0).unwrap();
            assert!(
                admits(g, st.me(), &(bob_key.clone(), bob_leaf.clone()), &rule, live_local_sk_exp, false).is_ok(),
                "Astra R9 M4: admits() must accept live invite even when raw corrected() >= rule.expires"
            );
            assert!(
                matches!(
                    admits(g, st.me(), &(bob_key, bob_leaf), &rule, expired_local_sk_exp, false),
                    Err(AdmitRefusal::Unknown)
                ),
                "admits() must still refuse once local validity window elapses"
            );
        }

        // Neon R9 L1: `duties::pass` with a live `SavedInviteSk` whose `sk.expires <= now_corr` must still schedule
        // a future timer in `alice.inner.timers` instead of clamping to `now_local` (`wait == 0`).
        {
            let mut st = alice.inner.lock();
            let hash = [0x88; 32];
            let sk = SavedInviteSk {
                sk: [0x11; 32],
                pk: [0x22; 32],
                carrier_url: url,
                expires: t_local.saturating_sub(60_000),
                expires_local_ms: live_local_sk_exp,
                issued_local_only: false,
            };
            put(&st.provider, &invite_sk_key(&gid.0, &hash), &sk).unwrap();
            st.invite_sks.insert((gid.0.clone(), hash), sk);
        }
        alice.inner.timers.lock().unwrap().remove(&gid.0);
        alice.inner.pass(&gid.0).await.unwrap();
        let scheduled = alice.inner.timers.lock().unwrap().get(&gid.0).copied();
        assert_eq!(
            scheduled,
            Some(live_local_sk_exp),
            "Neon R9 L1: duties::pass must schedule exact invite_sk local expiry instead of clamping to now_local"
        );

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }

    /// Round 9 Astra Low: When `commit_admission_db` applies a staged Add commit and extends `pending.expires` by 24h
    /// (`JOIN_PENDING_TTL_MS`), it MUST also extend `pending.expires_local_ms` by 24h so local-clock retry expiry honors
    /// the extension after a failed Welcome upload!
    #[tokio::test(flavor = "multi_thread")]
    async fn r9_astra_low_commit_admission_db_extends_expires_local_ms() {
        use crate::test_support::TestNet;
        use lmk_core::provider::SqliteProvider;

        let net = TestNet::new();
        let url = format!("https://{}", net.domain);
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();

        // Bob joins via a real invite so Alice's MLS group has a genuine `added` record at epoch 1.
        let inv = alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap();
        bob.join(&inv, None).await.unwrap();
        alice.caught_up(&gid.0).await.unwrap();

        let (ending, kp_ref) = {
            let st = alice.inner.read_state();
            let g = st.group(&gid.0).unwrap();
            let added = g.mls.added().iter().find(|a| a.epoch >= 1).expect("bob added record").clone();
            (added.epoch - 1, added.key_package_ref)
        };

        // Seed a staged `PendingAdmission` whose original `expires_local_ms` has ALREADY elapsed (simulating delayed
        // local Add application past the original invite expiry), then run `commit_admission_db`.
        let before_local = now();
        let stale_pending = PendingAdmission {
            epoch: ending,
            key_package_ref: kp_ref,
            joiner_eph_pk: [0x22; 32],
            invite_sk: [0x11; 32],
            join_resp_tag: [0x33; 32],
            join_resp_write_sk: [0x44; 32],
            carrier_url: url.clone(),
            committed: false,
            created_at: before_local.saturating_sub(3_600_000),
            expires: before_local.saturating_sub(60_000),
            expires_local_ms: before_local.saturating_sub(60_000),
        };
        let admitted = Admitted {
            commit: Bytes(b"c".to_vec()),
            welcome: Bytes(b"w".to_vec()),
            memberships: Vec::new(),
            added: Vec::new(),
            carrier: url,
            sig: Bytes(vec![0; 64]),
        };

        {
            let st = alice.inner.lock();
            let g = st.group(&gid.0).unwrap();
            put(&st.provider, &admitting_key(&gid.0, ending), &stale_pending).unwrap();
            let (updated, _) = State::commit_admission_db(&st.provider, g, &gid.0, ending, Some(&admitted))
                .unwrap()
                .expect("matching Add must commit PendingAdmission");
            assert!(updated.committed);
            assert!(
                updated.expires_local_ms >= before_local.saturating_add(JOIN_PENDING_TTL_MS),
                "Astra R9 Low: commit_admission_db must extend expires_local_ms by JOIN_PENDING_TTL_MS: {}",
                updated.expires_local_ms
            );
            assert!(
                !updated.is_expired(now(), None),
                "extended PendingAdmission must not immediately expire on local-clock check"
            );
            let persisted: PendingAdmission =
                get(&st.provider, &admitting_key(&gid.0, ending)).unwrap().expect("row persisted");
            assert_eq!(persisted.expires_local_ms, updated.expires_local_ms);
        }

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }

    /// Round 10 Astra M4: Issuing a 10-minute invite while the machine wall clock is 5 minutes fast (with home service
    /// compensating offset), then correcting the wall clock back 5 minutes and resyncing the home service clock, MUST
    /// expire the invite at 11 real minutes (`now_corr >= rule.expires`) even though `saved_sk_expires_local_ms` still
    /// has 4 local minutes left!
    #[tokio::test(flavor = "multi_thread")]
    async fn r10_astra_m4_synced_service_clock_expires_invite_after_wall_clock_correction() {
        use crate::test_support::TestNet;
        use lmk_core::provider::SqliteProvider;

        let t_now = now();
        // Invite issued 11 real minutes ago for 10 minutes: `rule.expires` is 1 minute in the past in real/service time,
        // while `saved_sk_expires_local_ms` (computed when machine clock was 5 min fast) still has 4 min + grace left!
        let rule_expires = t_now.saturating_sub(60_000);
        let stale_local_sk_exp = t_now
            .saturating_add(4 * 60_000)
            .saturating_add(INVITE_SK_REFUSAL_GRACE_MS);

        // Unit truth table: synced service clock takes precedence over `saved_sk_expires_local_ms`.
        assert!(
            rule_expired(rule_expires, stale_local_sk_exp, false, t_now, Some(t_now)),
            "Astra R10 M4: synced service clock past rule.expires MUST expire invite despite stale local deadline"
        );
        assert!(
            !rule_expired(t_now.saturating_add(60_000), stale_local_sk_exp, false, t_now, Some(t_now)),
            "synced service clock before rule.expires must keep invite valid"
        );
        // Unsynced cold start still falls back to `saved_sk_expires_local_ms` (preserving Astra R9 M4).
        assert!(
            !rule_expired(rule_expires, stale_local_sk_exp, false, t_now, None),
            "unsynced cold start must still honor saved_sk_expires_local_ms"
        );

        // End-to-end `admits()` check with a fresh synced service clock reading (`offset == 0`):
        lmk_proto::clock::heard(t_now, t_now, t_now);
        assert!(lmk_proto::clock::correct_if_synced(now()).is_some());

        let net = TestNet::new();
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();
        let (bob_key, bob_leaf) = {
            let st = bob.inner.read_state();
            (st.me().to_vec(), st.session.leaf.clone())
        };
        let rule = {
            let st = alice.inner.read_state();
            let me = st.me().to_vec();
            let joined = st.group(&gid.0).unwrap().mls.joined(&me).unwrap();
            Rule {
                hash: Bytes(vec![0x78; 32]),
                expires: rule_expires,
                by: Bytes(me),
                joined,
                to: None,
            }
        };
        {
            let st = alice.inner.read_state();
            let g = st.group(&gid.0).unwrap();
            assert!(
                matches!(
                    admits(g, st.me(), &(bob_key, bob_leaf), &rule, stale_local_sk_exp, false),
                    Err(AdmitRefusal::Unknown)
                ),
                "Astra R10 M4: admits() with synced clock MUST refuse expired invite even with 4m left on saved_sk_expires_local_ms"
            );
        }

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }

    /// Round 11 Astra M4 & M5:
    /// - M4: An invite issued cold (before any home-service clock reading, `issued_local_only = true`) at local 12:00
    ///   for 10 minutes while the home service is at 12:05 MUST stay valid after the home clock syncs at 12:06 local
    ///   (service 12:11) with 4 minutes of promised lifetime remaining.
    /// - M5: An invite issued synced with a 5-minute slow local clock (local 12:00, service 12:05, rule expires 12:15,
    ///   `expires_local_ms = 12:11`) MUST NOT have its `SavedInviteSk` swept when NTP corrects local clock forward to
    ///   12:11 (service 12:11 < 12:15 + grace)!
    #[test]
    fn r11_astra_m4_m5_cold_issued_invite_and_slow_clock_correction() {
        let t_issue_local = 1_700_000_000_000u64;
        let valid = 10 * 60_000;

        // M4: issued cold at local 12:00 (no home reading yet -> rule_expires = 12:10, issued_local_only = true).
        let cold_rule_expires = t_issue_local + valid;
        let cold_sk = SavedInviteSk {
            sk: [0x11; 32],
            pk: [0x22; 32],
            carrier_url: "https://relay.example".into(),
            expires: cold_rule_expires + INVITE_SK_REFUSAL_GRACE_MS,
            expires_local_ms: t_issue_local + valid + INVITE_SK_REFUSAL_GRACE_MS,
            issued_local_only: true,
        };
        // 6 minutes later (local 12:06), home service reading arrives with +5 min offset (service = 12:11).
        let t_redeem_local = t_issue_local + 6 * 60_000;
        let t_redeem_service = t_redeem_local + 5 * 60_000;
        assert!(
            !rule_expired(cold_rule_expires, cold_sk.expires_local_ms, cold_sk.issued_local_only, t_redeem_local, Some(t_redeem_service)),
            "Astra R11 M4: cold-issued invite must not expire 4 minutes early when +5m home reading arrives"
        );
        assert!(
            !cold_sk.is_expired(t_redeem_local, Some(t_redeem_service)),
            "Astra R11 M4: cold-issued SavedInviteSk must stay alive until local deadline"
        );
        assert!(
            rule_expired(cold_rule_expires, cold_sk.expires_local_ms, cold_sk.issued_local_only, t_issue_local + valid, Some(t_issue_local + valid + 5 * 60_000)),
            "cold-issued invite still expires at its promised local validity"
        );

        // M5: issued synced at local 12:00, service 12:05 -> rule expires 12:15, sk.expires = 12:16, expires_local_ms = 12:11.
        let slow_rule_expires = t_issue_local + 5 * 60_000 + valid;
        let slow_sk = SavedInviteSk {
            sk: [0x33; 32],
            pk: [0x44; 32],
            carrier_url: "https://relay.example".into(),
            expires: slow_rule_expires + INVITE_SK_REFUSAL_GRACE_MS,
            expires_local_ms: t_issue_local + valid + INVITE_SK_REFUSAL_GRACE_MS,
            issued_local_only: false,
        };
        // 6 minutes later, NTP steps slow local clock forward to 12:11 (synced service time is also 12:11).
        let t_corrected = t_issue_local + 11 * 60_000;
        assert!(
            !slow_sk.is_expired(t_corrected, Some(t_corrected)),
            "Astra R11 M5: correcting a slow clock forward must NOT sweep SavedInviteSk while service time < sk.expires"
        );
        assert!(
            slow_sk.next_expiry_local(t_corrected, Some(t_corrected)) > t_corrected,
            "next_expiry_local must schedule future service-time deadline, not already-elapsed local deadline"
        );
        assert!(
            slow_sk.is_expired(slow_sk.expires, Some(slow_sk.expires)),
            "SavedInviteSk still expires cleanly at service deadline"
        );
    }

    /// Wave 1B Test 1: `duties::expire` MUST consult `admission_disposition` and NOT drop an expired
    /// `node/admitting/*` row while `admitting_retry` reports `in_flight == true`, dropping it once no longer in flight
    /// (and never enqueueing uploads from `expire`).
    #[tokio::test(flavor = "multi_thread")]
    async fn duties_expire_respects_admitting_in_flight_guard() {
        use crate::test_support::TestNet;
        use lmk_core::provider::SqliteProvider;

        let net = TestNet::new();
        let url = format!("https://{}", net.domain);
        let (alice, _events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap();
        let gid = alice.create(net.settings()).unwrap();

        // Advance epoch to 1 so `cur_epoch > pending.epoch (0)` and `posted().is_none()`.
        let dev = Bytes(SigningKey::from_bytes(&[11u8; 32]).verifying_key().to_bytes().to_vec());
        alice.change_settings(&gid.0, |s| s.admitted.push(dev.clone())).await.unwrap();
        assert_eq!(alice.epoch(&gid.0).unwrap(), 1);

        // Stop background tasks for deterministic state assertions.
        alice.inner.carrier.shutdown();
        let tasks: Vec<_> = alice.inner.tasks.lock().unwrap().drain(..).collect();
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }

        let (invite_sk, _invite_pk) = sf::x25519_keypair();
        let (_joiner_sk, joiner_eph_pk) = sf::x25519_keypair();
        let expired_pa = PendingAdmission {
            epoch: 0,
            key_package_ref: [0x11; 32],
            joiner_eph_pk,
            invite_sk: *invite_sk,
            join_resp_tag: [0x22; 32],
            join_resp_write_sk: [0x33; 32],
            carrier_url: url,
            committed: true,
            created_at: 1,
            expires: 1,
            expires_local_ms: 1,
        };

        {
            let mut st = alice.inner.lock();
            put(&st.provider, &admitting_key(&gid.0, 0), &expired_pa).unwrap();
            st.admitting_retry.entry((gid.0.clone(), 0)).or_default().begin();
            st.carrier_out.clear();
            st.scrub = false;

            st.expire(&gid.0).unwrap();
            assert!(
                st.provider.get(&admitting_key(&gid.0, 0)).unwrap().is_some(),
                "duties::expire must not drop expired admitting row while admitting_retry is in flight"
            );
            assert!(
                st.admitting_retry.get(&(gid.0.clone(), 0)).is_some_and(|r| r.is_in_flight()),
                "in-flight admitting_retry entry must stay intact"
            );
            assert!(
                !st.carrier_out.iter().any(|op| matches!(
                    op,
                    CarrierOp::Upload { then: UploadCompletion::JoinResponse { .. }, .. }
                )),
                "duties::expire must never enqueue admission uploads"
            );

            // Clear in-flight state and re-run expire -> now `admission_disposition` returns Drop.
            let mono_now = st.mono_ms();
            st.admitting_retry
                .get_mut(&(gid.0.clone(), 0))
                .unwrap()
                .finish(false, mono_now, &OUTBOX_RETRY_BACKOFF_MS);
            st.expire(&gid.0).unwrap();
            assert!(
                st.provider.get(&admitting_key(&gid.0, 0)).unwrap().is_none(),
                "duties::expire must drop expired admitting row once no longer in flight"
            );
            assert!(!st.admitting_retry.contains_key(&(gid.0.clone(), 0)));
            assert!(st.scrub);
        }

        alice.shutdown().await.unwrap();
    }

    /// Wave 1B Test 2: `finish_join_response_upload` with a transient SQLite read error MUST retain the
    /// `admitting_retry` entry with bounded backoff (for both `ok = true` and `ok = false`) instead of deleting it.
    #[tokio::test(flavor = "multi_thread")]
    async fn finish_join_response_upload_retains_retry_on_sqlite_read_error() {
        use crate::test_support::TestNet;
        use lmk_core::provider::SqliteProvider;

        let dir = tempfile::tempdir().unwrap();
        let alice_db = dir.path().join("alice-adm-read-err.db");
        let net = TestNet::new();
        let url = format!("https://{}", net.domain);
        let (alice, _events) = Node::start(SqliteProvider::open(&alice_db).unwrap(), net.config(1)).await.unwrap();
        let gid = alice.create(net.settings()).unwrap();

        // Stop background tasks before injecting a SQLite fault on `lmk`.
        alice.inner.carrier.shutdown();
        let tasks: Vec<_> = alice.inner.tasks.lock().unwrap().drain(..).collect();
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }

        let (invite_sk, _invite_pk) = sf::x25519_keypair();
        let (_joiner_sk, joiner_eph_pk) = sf::x25519_keypair();
        let pa = PendingAdmission {
            epoch: 0,
            key_package_ref: [0x11; 32],
            joiner_eph_pk,
            invite_sk: *invite_sk,
            join_resp_tag: [0x22; 32],
            join_resp_write_sk: [0x33; 32],
            carrier_url: url,
            committed: true,
            created_at: now(),
            expires: corrected().saturating_add(600_000),
            expires_local_ms: now().saturating_add(600_000),
        };
        {
            let mut st = alice.inner.lock();
            put(&st.provider, &admitting_key(&gid.0, 0), &pa).unwrap();
            st.admitting_retry.entry((gid.0.clone(), 0)).or_default().begin();
        }

        // Inject a SQLite read failure by renaming `lmk` so `SELECT value FROM lmk WHERE key = ?1` returns Err.
        let fault_conn = rusqlite::Connection::open(&alice_db).unwrap();
        fault_conn.execute_batch("ALTER TABLE lmk RENAME TO lmk_bak;").unwrap();

        let mono_t0 = 10_000u64;
        {
            let mut st = alice.inner.lock();
            st.finish_join_response_upload(&gid.0, 0, true, mono_t0);
            let lane = st
                .admitting_retry
                .get(&(gid.0.clone(), 0))
                .expect("SQLite read error on ok=true must retain admitting_retry");
            assert!(!lane.is_in_flight());
            assert!(!lane.is_due(mono_t0), "retained lane must back off");
            assert!(lane.is_due(mono_t0 + OUTBOX_RETRY_BACKOFF_MS[0]));

            // Also verify `ok = false` under SQLite read error retains and advances backoff.
            st.admitting_retry.get_mut(&(gid.0.clone(), 0)).unwrap().begin();
            st.finish_join_response_upload(&gid.0, 0, false, mono_t0);
            let lane = st
                .admitting_retry
                .get(&(gid.0.clone(), 0))
                .expect("SQLite read error on ok=false must retain admitting_retry");
            assert!(!lane.is_in_flight());
            assert!(!lane.is_due(mono_t0));
            assert!(lane.is_due(mono_t0 + OUTBOX_RETRY_BACKOFF_MS[1]));
        }

        // Restore `lmk` and verify the durable row survived and now completes cleanly on `ok = true`.
        fault_conn.execute_batch("ALTER TABLE lmk_bak RENAME TO lmk;").unwrap();
        drop(fault_conn);
        {
            let mut st = alice.inner.lock();
            assert!(st.provider.get(&admitting_key(&gid.0, 0)).unwrap().is_some());
            st.finish_join_response_upload(&gid.0, 0, true, mono_t0 + 20_000);
            assert!(st.provider.get(&admitting_key(&gid.0, 0)).unwrap().is_none());
            assert!(!st.admitting_retry.contains_key(&(gid.0.clone(), 0)));
        }

        alice.shutdown().await.unwrap();
    }

    /// Wave 1B Test 3: When a `PendingWelcome` is retained for `secret_hash`, neither a late
    /// `finish_join_request_upload(..., false, ...)` nor an explicit re-join (`join_link`) creates a competing
    /// `joining_retry` entry or discards the retained `PendingWelcome`.
    #[tokio::test(flavor = "multi_thread")]
    async fn pending_welcome_preserved_against_late_join_request_upload_and_rejoin() {
        use std::sync::Mutex as StdMutex;
        use crate::test_support::TestNet;
        use lmk_carrier::{BoxFuture, CarrierError, Cursor, EnvelopeCarrier, PullPage, WatchResult};
        use lmk_core::provider::SqliteProvider;

        #[derive(Clone)]
        struct TagRecordingCarrier {
            inner: lmk_carrier::MemoryCarrier,
            put_tags: Arc<StdMutex<Vec<[u8; 32]>>>,
        }
        impl EnvelopeCarrier for TagRecordingCarrier {
            fn put_signed<'a>(
                &'a self,
                tag: &'a [u8; 32],
                write_pk: &'a [u8; 32],
                put_sig: &'a [u8; 64],
                wire: Vec<u8>,
            ) -> BoxFuture<'a, Result<Option<String>, CarrierError>> {
                self.put_tags.lock().unwrap().push(*tag);
                self.inner.put_signed(tag, write_pk, put_sig, wire)
            }
            fn pull<'a>(
                &'a self,
                tag: &'a [u8; 32],
                cursor: &'a Cursor,
                limit: usize,
            ) -> BoxFuture<'a, Result<PullPage, CarrierError>> {
                self.inner.pull(tag, cursor, limit)
            }
            fn watch<'a>(
                &'a self,
                tags: &'a [([u8; 32], Cursor)],
                timeout: Duration,
            ) -> BoxFuture<'a, Result<WatchResult, CarrierError>> {
                self.inner.watch(tags, timeout)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let bob_db = dir.path().join("bob-pw-preserve.db");
        let net = TestNet::new();
        let bob_put_tags = Arc::new(StdMutex::new(Vec::new()));
        let recording = TagRecordingCarrier { inner: net.carrier.clone(), put_tags: bob_put_tags.clone() };
        let mut bob_cfg = net.config(2);
        bob_cfg.carriers = Arc::new(move |_| Ok(Arc::new(recording.clone())));

        let (alice, _) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap();
        let (bob, _) = Node::start(SqliteProvider::open(&bob_db).unwrap(), bob_cfg).await.unwrap();

        let gid = alice.create(net.settings()).unwrap();
        let invite = alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap();
        let secret_hash: [u8; 32] = Sha256::digest(invite.secret).into();

        let trigger_conn = rusqlite::Connection::open(&bob_db).unwrap();
        trigger_conn
            .execute_batch(
                "CREATE TRIGGER fail_bob_pw_groups
                 BEFORE INSERT ON lmk
                 WHEN NEW.key = X'6e6f64652f67726f757073'
                 BEGIN
                     SELECT RAISE(ABORT, 'injected persistent storage fault');
                 END;",
            )
            .unwrap();

        let bob_join1 = {
            let b = bob.clone();
            let inv = invite.clone();
            tokio::spawn(async move { b.join(&inv, None).await })
        };

        let join_req_tag = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                {
                    let st = bob.inner.read_state();
                    if st.pending_welcomes.contains_key(&secret_hash)
                        && let Some(pj) = st.pending_joins.get(&secret_hash)
                    {
                        return pj.join_req_tag;
                    }
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("Bob must retain Admitted in pending_welcomes");

        let join_req_puts_before = bob_put_tags.lock().unwrap().iter().filter(|&&t| t == join_req_tag).count();

        // 1. Late `finish_join_request_upload(..., false, ...)` MUST NOT recreate `joining_retry` or drop `pending_welcomes`.
        {
            let mut st = bob.inner.lock();
            let t = st.mono_ms();
            st.finish_join_request_upload(secret_hash, false, t);
            assert!(
                !st.joining_retry.contains_key(&secret_hash),
                "late finish_join_request_upload must not recreate joining_retry when PendingWelcome is retained"
            );
            assert!(
                st.pending_welcomes.contains_key(&secret_hash),
                "late finish_join_request_upload must keep retained PendingWelcome"
            );
        }

        // 2. Explicit re-join (`join_link`) while storage fault persists MUST NOT create `joining_retry`,
        //    send a redundant SfJoinRequest, or discard `PendingWelcome`.
        let rejoin_res = bob.inner.join_link(&invite, None, Duration::from_millis(250)).await;
        assert!(rejoin_res.is_err(), "re-join while storage fault persists should time out without joining");
        {
            let st = bob.inner.read_state();
            assert!(
                !st.joining_retry.contains_key(&secret_hash),
                "explicit join_link must not create joining_retry when PendingWelcome is retained"
            );
            assert!(
                st.pending_welcomes.contains_key(&secret_hash),
                "explicit join_link must preserve retained PendingWelcome"
            );
        }
        assert_eq!(
            bob_put_tags.lock().unwrap().iter().filter(|&&t| t == join_req_tag).count(),
            join_req_puts_before,
            "explicit join_link must send zero redundant SfJoinRequest PUTs"
        );

        // 3. Clear storage fault and explicitly re-join (`join_link`) -> immediate local retry applies retained Welcome!
        trigger_conn.execute_batch("DROP TRIGGER fail_bob_pw_groups;").unwrap();
        drop(trigger_conn);

        let joined_gid = bob.inner.join_link(&invite, None, Duration::from_secs(10)).await.unwrap();
        assert_eq!(joined_gid, gid);
        assert_eq!(bob_join1.await.unwrap().unwrap(), gid);
        assert_eq!(
            bob_put_tags.lock().unwrap().iter().filter(|&&t| t == join_req_tag).count(),
            join_req_puts_before,
            "re-join recovery must apply retained Welcome locally with zero redundant SfJoinRequest PUTs"
        );
        assert!(bob.groups().contains(&gid));
        assert!(bob.inner.read_state().pending_welcomes.is_empty());
        assert!(bob.inner.read_state().pending_joins.is_empty());

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }

    /// Astra Wave 1 Medium #2 regression: when a due `admitting_retry` lane hits a SQLite/deserialization error in
    /// `poll_admission_outbox`, that lane must advance its backoff (no 10 ms spin) and polling must continue to the
    /// remaining admitting lanes instead of aborting the sweep early.
    #[tokio::test(flavor = "multi_thread")]
    async fn astra_r1_m2_poll_admission_outbox_advances_backoff_and_continues_on_error() {
        use crate::carrier::OutboxLane;
        use crate::test_support::TestNet;
        use lmk_core::provider::SqliteProvider;

        let net = TestNet::new();
        let (alice, _) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap();
        alice.inner.wait_resumed().await;
        let gid = alice.create(net.settings()).unwrap();

        {
            let mut st = alice.inner.lock();
            // Lane 1 (epoch 1): corrupt JSON so `get::<PendingAdmission>` returns Err.
            st.provider.put(&admitting_key(&gid.0, 1), b"{not-valid-json").unwrap();
            st.admitting_retry.insert((gid.0.clone(), 1), OutboxLane::default());

            // Lane 2 (epoch 2): missing row so `poll_admission_outbox` must reach and prune it!
            st.admitting_retry.insert((gid.0.clone(), 2), OutboxLane::default());

            let mono_now = st.mono_ms();
            st.poll_admission_outbox(mono_now).unwrap();

            // Lane 1 must still exist with a future backoff deadline (> mono_now).
            let lane1 = st
                .admitting_retry
                .get(&(gid.0.clone(), 1))
                .expect("failing admitting lane must be retained for retry");
            assert!(
                !lane1.is_due(mono_now),
                "failing admitting lane must advance backoff past mono_now so polling does not spin at 10 ms"
            );
            assert!(
                lane1.is_due(mono_now + OUTBOX_RETRY_BACKOFF_MS[0]),
                "failing admitting lane must become due once backoff elapses"
            );

            // Lane 2 must have been visited and pruned cleanly (not starved by Lane 1's error!).
            assert!(
                !st.admitting_retry.contains_key(&(gid.0.clone(), 2)),
                "later admitting lanes must still be processed after an earlier lane fails"
            );
        }

        alice.shutdown().await.unwrap();
    }
}
