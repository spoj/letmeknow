//! `#17.` inviter-only admission over a single rendezvous blind S&F carrier URL.
//!
//! - ONLY the inviter (`by`) persists `(invite_sk, invite_pk, carrier_url)` locally in `node/invite_sk/<gid>/<hash>`
//!   (with machine-local TTL aligned with `JOIN_PENDING_TTL_MS`), watches `join_req_tag`, commits the `Add` (persisting
//!   `commit_key(gid, epoch)` inside `reading.rs::apply()`), and emits a one-shot `SfJoinResponse::Admitted`.
//! - The inviter encodes `carrier: Some(url)` into the `#17.` invite link whenever `url != https://<domain>` (and
//!   always for `Carrier::Mailbox { url }`), so inviter and joiner are structurally bound to the exact same rendezvous
//!   carrier URL (`link.carrier_url()`).
//! - The joiner persists `PendingJoin` in `node/joining/<sha256(secret)>` BEFORE uploading `SfJoinRequest`, retries
//!   periodically (`30s..5m` backoff) with a fresh random 24-byte XChaCha20-Poly1305 nonce (so retries obtain a new
//!   `sha256` / `seq` past carrier dedup and wake a live inviter's `/sf/1/watch` -> `logged_commit()` ->
//!   `re_reply_admitted()`), and watches `join_resp_tag` across restarts until a valid `Admitted` passes `Group::join`
//!   or an inviter-authenticated refusal arrives (`sender_eph_pk == link.invite_pk`).

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use lmk_core::group::{
    Change, Group, Invited, delete_key_package, is_storage_error, key_package_leaf, key_package_reference,
};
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
    UploadScope, invite_sk_key,
};
use crate::groups::CommitRejected;
use crate::reading::commit_key;
use crate::{G, Inner, Node, Rec, Rule, State, get, now, put, resolve_savepoint};

/// How long `Node::join()` awaits an answer before returning a timeout error (the persisted `PendingJoin` continues
/// watching in the background until expiry or `cancel_join`).
const JOIN_WAIT_LIMIT: Duration = Duration::from_secs(60);
/// Machine-local retention of a joiner's `PendingJoin` record and inviter `SavedInviteSk` re-reply window (24 hours).
pub(crate) const JOIN_PENDING_TTL_MS: u64 = 24 * 3600 * 1000;
/// Maximum inbound join requests handled per minute per `(gid, invite_hash)`.
pub(crate) const MAX_JOIN_REQUESTS_PER_MIN: usize = 20;
/// Maximum outbound `Answer::Refused` PUTs per minute per `(gid, invite_hash)`.
pub(crate) const MAX_JOIN_REFUSALS_PER_MIN: usize = 10;
/// Bounded in-process retry schedule when `admit_sf_join` hits a transient error (ms).
const ADMIT_TRANSIENT_RETRY_MS: [u64; 3] = [2_000, 5_000, 10_000];

/// Outcome of synchronous join-response processing inside `downlink::post_commit`.
pub(crate) enum JoinRespAction {
    Done,
    Joined { gid: Vec<u8>, uses_directory: bool },
    StorageError,
}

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

/// Distinguishes expected policy refusals and unexpected definitive refusals from transient network/race/service errors.
enum AdmitError {
    Policy(AdmitRefusal),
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

pub(crate) fn joining_prefix() -> &'static [u8] {
    b"node/joining/"
}

pub(crate) fn joining_key(secret_hash: &[u8; 32]) -> Vec<u8> {
    [joining_prefix(), secret_hash.as_slice()].concat()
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
    #[serde(default)]
    pub expires: u64,
    /// Machine-local wall-clock creation timestamp (`clock::now()`).
    #[serde(default)]
    pub created_local_ms: u64,
}

impl PendingJoin {
    /// Machine-local expiry deadline (`created_local_ms + JOIN_PENDING_TTL_MS`, with legacy `0.28.5` fallback
    /// `expires + MAX_OFFSET` when `created_local_ms == 0`).
    pub(crate) fn expiry_local_ms(&self) -> u64 {
        if self.created_local_ms > 0 {
            self.created_local_ms.saturating_add(JOIN_PENDING_TTL_MS)
        } else {
            self.expires.saturating_add(lmk_proto::clock::MAX_OFFSET)
        }
    }

    pub(crate) fn is_expired(&self, now_local: u64) -> bool {
        now_local >= self.expiry_local_ms()
    }
}

impl Drop for PendingJoin {
    fn drop(&mut self) {
        self.secret.zeroize();
        self.joiner_eph_sk.zeroize();
    }
}

impl Node {
    /// Creates an inviter-only `#17.` invite valid for `valid` milliseconds.
    ///
    /// Persists `(invite_sk, invite_pk, carrier_url)` locally in `node/invite_sk/<gid>/<hash>` with local TTL aligned
    /// with `JOIN_PENDING_TTL_MS`, watches `join_req_tag`, and records `Control::Invite { hash, expires }` on the wire
    /// using the membership service clock.
    pub async fn invite(&self, gid: &[u8], valid: u64, to: Option<&[u8]>) -> Result<Invite> {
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
        let expires = corrected().saturating_add(valid);
        let expires_local_ms = now_local.saturating_add(valid).saturating_add(JOIN_PENDING_TTL_MS);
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
                expires: expires_local_ms,
                expires_local_ms,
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

/// Whether `g`, as it stands, admits a joiner by its key and leaf data, by an invite, as the inviter `me`.
fn admits(g: &G, me: &[u8], (joiner, leaf): &(Vec<u8>, Leaf), rule: &Rule) -> std::result::Result<(), AdmitRefusal> {
    let members = g.mls.members();
    if corrected() >= rule.expires || g.mls.used(&rule.hash.0) {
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
    /// failure propagates cleanly and never drops `pending_joins` while leaving SQLite/OpenMLS state behind.
    pub(crate) fn cancel_pending_join(&mut self, secret_hash: &[u8; 32]) -> Result<()> {
        let Some(pending) = self.pending_joins.get(secret_hash).cloned() else {
            self.joining_retry.remove(secret_hash);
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
        self.scrub = true;
        self.carrier_out.push(CarrierOp::SyncSubscriptions);
        Ok(())
    }

    /// Sweeps expired `node/joining/*` records at runtime and scrubs their `KeyPackage`s.
    pub(crate) fn sweep_expired_joins(&mut self) -> Result<()> {
        let now_local = now();
        let expired: Vec<[u8; 32]> = self
            .pending_joins
            .iter()
            .filter(|(_, p)| p.is_expired(now_local))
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
        let expired: Vec<(Vec<u8>, [u8; 32])> = self
            .invite_sks
            .iter()
            .filter(|(_, sk)| sk.is_expired(now_local))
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
            if pending.is_expired(now_local) {
                self.cancel_pending_join(&secret_hash)?;
                continue;
            }
            if let Err(err) = self.enqueue_join_request(secret_hash, &pending) {
                tracing::warn!("skipping invalid persisted pending join: {err:#}");
            }
        }
        Ok(())
    }

    /// Seals and enqueues `SfJoinRequest` (with fresh random 24-byte nonce) for a persisted `PendingJoin`.
    pub(crate) fn enqueue_join_request(&mut self, secret_hash: [u8; 32], pending: &PendingJoin) -> Result<()> {
        let op = seal_join_request(secret_hash, pending)?;
        self.joining_retry.entry(secret_hash).or_default().begin();
        self.carrier_out.push(op);
        Ok(())
    }

    /// Handles post-PUT completion for an outbound `SfJoinRequest`.
    pub(crate) fn finish_join_request_upload(&mut self, secret_hash: [u8; 32], ok: bool, now_ms: u64) {
        if !self.pending_joins.contains_key(&secret_hash) {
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

    /// Drives periodic retries for unexpired `pending_joins` from `poll()`.
    pub(crate) fn poll_pending_joins(&mut self, mono_now: u64) -> Result<()> {
        let now_local = now();
        let due_joins: Vec<[u8; 32]> = self
            .joining_retry
            .iter()
            .filter(|(_, r)| r.is_due(mono_now))
            .map(|(h, _)| *h)
            .collect();
        for secret_hash in due_joins {
            let Some(pending) = self.pending_joins.get(&secret_hash).cloned() else {
                self.joining_retry.remove(&secret_hash);
                continue;
            };
            if pending.is_expired(now_local) {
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

    /// Re-enqueues any unexpired `pending_joins` targeting `url` on carrier recovery or store-epoch wipe.
    pub(crate) fn reenqueue_pending_joins_for_url(&mut self, url: &str) -> Result<()> {
        let now_local = now();
        let join_keys: Vec<[u8; 32]> = self
            .pending_joins
            .iter()
            .filter(|(h, p)| {
                !p.is_expired(now_local)
                    && p.carrier_url == url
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

/// Seals `SfJoinRequest` using a fresh random 24-byte XChaCha20-Poly1305 nonce so retries produce a distinct
/// `sha256` / `seq` past carrier `(tag, sha256)` dedup and wake a live inviter's `/sf/1/watch`.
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
    let wire = sf::seal_v2_with_key_random_nonce(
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
        let carrier_url = link.carrier_url();
        let secret_hash: [u8; 32] = Sha256::digest(link.secret).into();
        let invited = Invited::new(Bytes(link.by.to_vec()), link.joined, &link.secret);
        let invite_hash: [u8; 32] = invited.hash(&link.group).0.as_slice().try_into()?;

        {
            let mut st = self.lock();
            ensure!(!st.groups.contains_key(link.group.as_slice()), "this session is in that group already");
            self.join_refusals.lock().unwrap().remove(&secret_hash);
            let now_local = now();
            let reusable = match st.pending_joins.get(&secret_hash).cloned() {
                Some(existing) if !existing.is_expired(now_local) => Some(existing),
                Some(_) => {
                    st.cancel_pending_join(&secret_hash)?;
                    None
                }
                None => None,
            };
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
                                expires: now_local.saturating_add(JOIN_PENDING_TTL_MS),
                                created_local_ms: now_local,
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

    /// Synchronously processes a pulled `SfJoinResponse` inside `downlink::post_commit`:
    /// commits `Group::join` atomically on `Ok(Admitted)`, signals `StorageError` so the watcher resets
    /// `WatchCursors[join_resp_tag] = 0` and sleeps 1 s (no `PendingWelcome`), or cancels on authenticated `Refused`.
    pub(crate) fn handle_join_response_sync(
        self: &Arc<Self>,
        secret_hash: [u8; 32],
        sender_eph_pk: [u8; 32],
        resp: SfJoinResponse,
    ) -> JoinRespAction {
        let Some(pending) = self.read_state().pending_joins.get(&secret_hash).cloned() else {
            return JoinRespAction::Done;
        };
        match resp {
            Answer::Ok(admitted) => match self.welcome_commit(admitted, &pending, secret_hash) {
                Ok((gid, uses_directory)) => JoinRespAction::Joined { gid, uses_directory },
                Err(error) if is_storage_error(&error) => {
                    tracing::warn!(
                        "local storage error joining group from Welcome (KeyPackage preserved; resetting join_resp_tag cursor): {error:#}"
                    );
                    JoinRespAction::StorageError
                }
                Err(error) => {
                    tracing::debug!("ignoring invalid SfJoinResponse::Admitted: {error:#}");
                    JoinRespAction::Done
                }
            },
            Answer::Refused { refused } => {
                // Cryptographic inviter authentication: ONLY honor Refused when sealed by the sole inviter's `invite_sk`.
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
                JoinRespAction::Done
            }
        }
    }

    /// Joins the group a `PendingJoin` names from an `Admitted` response inside ONE outer SQLite savepoint
    /// (enclosing `Group::join()` KeyPackage consumption, epoch keys, first log, `node/groups`, and `node/joining/`
    /// deletion so any storage failure rolls back the consumed KeyPackage and preserves `PendingJoin`).
    fn welcome_commit(&self, admitted: Admitted, pending: &PendingJoin, secret_hash: [u8; 32]) -> Result<(Vec<u8>, bool)> {
        let mut st = self.lock();
        if st.groups.contains_key(pending.group.as_slice()) {
            st.provider.delete(&joining_key(&secret_hash))?;
            st.pending_joins.remove(&secret_hash);
            st.joining_retry.remove(&secret_hash);
            st.scrub = true;
            let uses_directory = matches!(st.effective_carrier(&pending.group), Some(Carrier::Directory) | None);
            return Ok((pending.group.to_vec(), uses_directory));
        }
        let mono_order = st.mono.order();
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
                    since: own,
                    own_epoch_state: (own, 0, 0, 0),
                    ..Rec::default()
                };
                rec.authors = mls
                    .memberships()
                    .iter()
                    .map(|m| crate::held::Author::new(m.key.clone(), m.joined, 0, m.joined >= own))
                    .collect();
                // Astra H2: start newly welcomed groups with `initial_head_checked = false` so delayed Welcomes
                // MUST verify the current log head via `read_group()` before subscribing or delivering peer messages.
                let mut g = G::new(mls, rec);
                g.last_carrier_change_mono = mono_order;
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

        let uses_directory = matches!(st.effective_carrier(&gid), Some(Carrier::Directory) | None);
        st.pending_joins.remove(&secret_hash);
        st.joining_retry.remove(&secret_hash);
        st.scrub = true;
        if let Err(err) = st.present(&gid) {
            tracing::warn!("queuing initial intro after join failed: {err:#}");
        }
        st.carrier_out.push(CarrierOp::SyncSubscriptions);
        Ok((gid, uses_directory))
    }

    /// Post-Welcome async follow-up: refreshes directories, verifies the current log head via `read_group()`,
    /// commits `merge()`, and wakes any `Node::join()` waiter.
    pub(crate) async fn finish_welcome(self: Arc<Self>, gid: Vec<u8>, uses_directory: bool) {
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
        self.join_notify.notify_waiters();
    }

    /// Reserves one per-minute inbound join-request slot for `(gid, invite_hash)` and binds `permit` and `req`
    /// into an [`AdmittedJoinRequest`].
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
        let Ok(wire) = sf::seal_v2_with_key_random_nonce(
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
            then: UploadCompletion::OneShot(UploadScope::Group(gid)),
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

        let (rule, joiner, carrier_url) = {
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
            let carrier_url = st
                .invite_sks
                .get(&(gid.clone(), expected_hash))
                .map(|sk| sk.carrier_url.clone())
                .unwrap_or_else(|| g.mls.carrier().to_owned());
            (rule, joiner, carrier_url)
        };

        let resp_ch = sf::join_resp_keys(&gid_arr, &expected_hash, &joiner_eph_pk);

        // Idempotent re-reply if this KeyPackage was already added by us (checked before and after caught_up,
        // and BEFORE `rule.expires` so joiner `PendingJoin` retries recover across crashes/blips for 24 h).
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
            admits(g, st.me(), &joiner, &rule).map_err(AdmitError::Policy)?;
        }

        let add = Change { add: vec![key_package.0.clone()], invite: Some(invited), ..Change::default() };
        let rule_for_change = rule.clone();
        let joiner_for_change = joiner.clone();

        let commit_res = self
            .commit(&gid, move |st, g| {
                admits(g, st.me(), &joiner_for_change, &rule_for_change)?;
                Ok(Some(add.clone()))
            })
            .await;

        match commit_res {
            Ok(Some(epoch)) => self
                .re_reply_admitted(&gid, epoch, &resp_ch, invite_sk, joiner_eph_pk, carrier_url)
                .map_err(AdmitError::Transient),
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
        let wire = sf::seal_v2_with_key_random_nonce(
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
            then: UploadCompletion::OneShot(UploadScope::Group(gid.to_vec())),
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn n3_local_clock_pending_join_and_saved_invite_sk_expiry_with_legacy_compat() {
        let t = now();
        let pj = PendingJoin {
            secret: [1; 16],
            domain: "example.test".into(),
            service_key: [2; 32],
            group: [3; 16],
            by: [4; 32],
            joined: 0,
            invite_pk: [5; 32],
            carrier_url: "https://example.test".into(),
            key_package: Bytes(vec![1]),
            key_package_ref: [6; 32],
            joiner_eph_sk: [7; 32],
            joiner_eph_pk: [8; 32],
            join_req_tag: [9; 32],
            join_resp_tag: [10; 32],
            leave: None,
            expires: 0,
            created_local_ms: t,
        };
        assert!(!pj.is_expired(t + JOIN_PENDING_TTL_MS - 1));
        assert!(pj.is_expired(t + JOIN_PENDING_TTL_MS));

        // Legacy 0.28.5 row lacking `created_local_ms` falls back to `expires + MAX_OFFSET`.
        let mut legacy_pj = pj.clone();
        legacy_pj.created_local_ms = 0;
        legacy_pj.expires = t;
        assert!(!legacy_pj.is_expired(t + lmk_proto::clock::MAX_OFFSET - 1));
        assert!(legacy_pj.is_expired(t + lmk_proto::clock::MAX_OFFSET));

        // SavedInviteSk deserializes 0.28.5 rows containing removed `issued_local_only` field cleanly.
        let legacy_sk_json = serde_json::json!({
            "sk": vec![1u8; 32],
            "pk": vec![2u8; 32],
            "carrier_url": "https://example.test",
            "expires": t,
            "expires_local_ms": 0,
            "issued_local_only": true,
        });
        let legacy_sk: SavedInviteSk = serde_json::from_value(legacy_sk_json).unwrap();
        assert!(!legacy_sk.is_expired(t + lmk_proto::clock::MAX_OFFSET - 1));
        assert!(legacy_sk.is_expired(t + lmk_proto::clock::MAX_OFFSET));
    }

    /// Critical N3 guard: when a live inviter's one-shot `Admitted` PUT is dropped by the carrier, joiner's
    /// `PendingJoin` retry seals `SfJoinRequest` with a random 24-byte nonce (bypassing real `(tag, sha256)` dedup
    /// on `MemoryCarrier`), advances `join_req_tag` head `seq = 1 -> 2` to wake the live inviter's `/sf/1/watch`,
    /// hits `logged_commit() -> re_reply_admitted()`, and admits the joiner cleanly!
    #[tokio::test(flavor = "multi_thread")]
    async fn n3_dropped_admitted_put_recovers_on_live_inviter_via_random_nonce_pending_join_retry() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use lmk_carrier::{BoxFuture, CarrierError, Cursor, EnvelopeCarrier, MemoryCarrier, PullPage, WatchResult};
        use lmk_core::provider::SqliteProvider;
        use crate::test_support::TestNet;

        #[derive(Clone)]
        struct DropFirstAdmittedCarrier {
            inner: MemoryCarrier,
            join_req_tag: Arc<std::sync::Mutex<Option<[u8; 32]>>>,
            join_req_puts: Arc<AtomicUsize>,
            drop_first_resp: Arc<AtomicBool>,
        }

        impl EnvelopeCarrier for DropFirstAdmittedCarrier {
            fn put_signed<'a>(
                &'a self,
                tag: &'a [u8; 32],
                pk: &'a [u8; 32],
                sig: &'a [u8; 64],
                wire: Vec<u8>,
            ) -> BoxFuture<'a, Result<Option<String>, CarrierError>> {
                Box::pin(async move {
                    let is_req = self.join_req_tag.lock().unwrap().is_some_and(|t| t == *tag);
                    if !is_req
                        && self.join_req_puts.load(Ordering::SeqCst) >= 1
                        && self.drop_first_resp.swap(false, Ordering::SeqCst)
                    {
                        // Drop Alice's first one-shot `Admitted` PUT on `join_resp_tag`!
                        return Err(CarrierError::Transport("simulated dropped one-shot Admitted PUT".into()));
                    }
                    let res = self.inner.put_signed(tag, pk, sig, wire).await?;
                    if is_req {
                        self.join_req_puts.fetch_add(1, Ordering::SeqCst);
                    }
                    Ok(res)
                })
            }

            fn pull<'a>(&'a self, tag: &'a [u8; 32], cursor: &'a Cursor, limit: usize) -> BoxFuture<'a, Result<PullPage, CarrierError>> {
                self.inner.pull(tag, cursor, limit)
            }

            fn watch<'a>(&'a self, tags: &'a [([u8; 32], Cursor)], timeout: Duration) -> BoxFuture<'a, Result<WatchResult, CarrierError>> {
                self.inner.watch(tags, timeout)
            }
        }

        let net = TestNet::new();
        let req_tag_slot = Arc::new(std::sync::Mutex::new(None));
        let req_puts = Arc::new(AtomicUsize::new(0));
        let drop_first_resp = Arc::new(AtomicBool::new(true));
        let wrapped = DropFirstAdmittedCarrier {
            inner: net.carrier.clone(),
            join_req_tag: req_tag_slot.clone(),
            join_req_puts: req_puts.clone(),
            drop_first_resp: drop_first_resp.clone(),
        };
        let carrier_factory: crate::CarrierFactory = Arc::new(move |_| Ok(Arc::new(wrapped.clone())));

        let mut alice_cfg = net.config(1);
        alice_cfg.carriers = carrier_factory.clone();
        let mut bob_cfg = net.config(2);
        bob_cfg.carriers = carrier_factory;

        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), alice_cfg).await.unwrap().0;
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), bob_cfg).await.unwrap().0;

        let gid = alice.create(net.settings()).unwrap();
        let invite = alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap();
        let invited = Invited::new(Bytes(invite.by.to_vec()), invite.joined, &invite.secret);
        let invite_hash: [u8; 32] = invited.hash(&invite.group).0.as_slice().try_into().unwrap();
        *req_tag_slot.lock().unwrap() = Some(sf::join_req_keys(&invite.group, &invite_hash).tag);

        // Verify inviter `SavedInviteSk` local TTL is aligned with `JOIN_PENDING_TTL_MS`.
        {
            let st = alice.inner.read_state();
            let sk = &st.invite_sks[&(gid.0.clone(), invite_hash)];
            assert!(
                sk.expires_local_ms >= now().saturating_add(JOIN_PENDING_TTL_MS).saturating_sub(10_000),
                "SavedInviteSk local TTL must be aligned with JOIN_PENDING_TTL_MS"
            );
        }

        let bob_join = {
            let bob_cl = bob.clone();
            let inv = invite.clone();
            tokio::spawn(async move { bob_cl.join(&inv, None).await })
        };

        // Wait until Alice committed Bob's Add AND Alice's first one-shot Admitted PUT was dropped!
        tokio::time::timeout(Duration::from_secs(10), async {
            while alice.members(&gid.0).unwrap().len() < 2 || drop_first_resp.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("Alice must commit Bob and have first one-shot Admitted PUT dropped");
        assert!(bob.groups().is_empty(), "Bob must still be waiting after first Admitted PUT was dropped");

        // Advance Bob's monotonic clock past the 30 s `JOIN_REUPLOAD_BACKOFF_MS[0]` rung and poke Bob's poll loop ->
        // Bob retries `SfJoinRequest` with a random 24-byte nonce -> fresh seq (2 > 1) wakes live Alice!
        bob.inner.mono.advance(35_000);
        bob.inner.poke.notify_one();

        let joined_gid = tokio::time::timeout(Duration::from_secs(10), bob_join)
            .await
            .expect("PendingJoin random-nonce retry must wake live inviter and deliver Admitted")
            .unwrap()
            .unwrap();
        assert_eq!(joined_gid, gid);
        assert!(bob.groups().contains(&gid));

        let req_tag = req_tag_slot.lock().unwrap().unwrap();
        let page = net.carrier.pull(&req_tag, &Cursor::from_u64(0), 16).await.unwrap();
        let seqs: Vec<u64> = page.items.iter().filter_map(|it| it.cursor.as_u64().ok()).collect();
        assert!(
            seqs.len() >= 2 && seqs[1] > seqs[0],
            "random-nonce SfJoinRequest retry must advance carrier seq past (tag, sha256) dedup, got seqs={seqs:?}"
        );

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }

    /// Round 2 Astra H3 + N3 WatchCursors guard: If SQLite fails on `b"node/groups"` inside `welcome_commit()`
    /// AFTER `Group::join()` ran, the outer savepoint rolls back the consumed KeyPackage, preserves `PendingJoin`,
    /// resets `WatchCursors[join_resp_tag]` to `0` and sleeps 1 s (no tight loop), and retrying succeeds cleanly!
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

        let bob_join = {
            let bob_clone = bob.clone();
            let inv = invite.clone();
            tokio::spawn(async move { bob_clone.join(&inv, None).await })
        };

        tokio::time::timeout(Duration::from_secs(10), async {
            while alice.members(&gid.0).unwrap().len() < 2 {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("Alice must admit Bob");
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(bob.groups().is_empty(), "Bob must not register group while node/groups fails");
        assert!(!bob.inner.read_state().pending_joins.is_empty(), "PendingJoin must remain intact on storage error");
        let kp_count: i64 = trigger_conn
            .query_row("SELECT count(*) FROM openmls_key_packages", [], |r| r.get(0))
            .unwrap();
        assert!(kp_count >= 1, "KeyPackage must NOT be consumed after welcome_commit() rollback");

        trigger_conn.execute_batch("DROP TRIGGER fail_bob_node_groups;").unwrap();
        drop(trigger_conn);

        let joined_gid = tokio::time::timeout(Duration::from_secs(15), bob_join)
            .await
            .expect("Bob join must complete cleanly via WatchCursors reset + 1s sleep after storage recovers")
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
                expires: now() + 60_000,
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
            assert!(format!("{err:#}").contains("injected key_package delete failure"));
            assert!(st.pending_joins.contains_key(&secret_hash));
            assert!(st.provider.get(&joining_key(&secret_hash)).unwrap().is_some());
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
    /// messages above a winning removal's `final_seq`.
    #[tokio::test(flavor = "multi_thread")]
    async fn r3_astra_h2_delayed_welcome_gated_on_initial_head_check() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use lmk_core::provider::SqliteProvider;
        use crate::test_support::TestNet;

        let net = TestNet::new();
        let (alice, _) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap();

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

        assert!(!carol.inner.read_state().group(&gid.0).unwrap().initial_head_checked);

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

        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(!carol.messages(&gid.0).unwrap().iter().any(|m| m.id == id2));

        block_carol_p1.store(false, Ordering::SeqCst);
        carol.caught_up(&gid.0).await.unwrap();
        assert!(carol.inner.read_state().group(&gid.0).unwrap().initial_head_checked);
        assert!(!carol.messages(&gid.0).unwrap().iter().any(|m| m.id == id2));

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
        carol.shutdown().await.unwrap();
    }
}
