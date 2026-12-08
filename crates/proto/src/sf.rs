//! Store-and-Forward (S&F) outer envelopes, stepped padding buckets, key derivation, `/sf/1/*` wire types, and
//! inner control payloads.

use std::{fmt, marker::PhantomData};

use anyhow::{Context, Result, bail, ensure};
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{Error as DeError, SeqAccess, Visitor},
};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::{head::Head, random::random};

// ── Domain separation strings (all 11 disjoint from existing `letmeknow ` strings) ──────────────────────────

/// MLS exporter label for per-epoch Plane 2 `CarrierKeys` IKM.
pub const CARRIER_LABEL: &str = "letmeknow epoch carrier v1";
/// HKDF-SHA256 salt for per-epoch `CarrierKeys` and v2 envelope DH keys.
pub const SF_HKDF_SALT: &[u8] = b"letmeknow sf hkdf v1\0";
/// HKDF-SHA256 info for Ed25519 write key (`write_sk`).
pub const SF_WRITE_KEY_INFO: &[u8] = b"letmeknow sf write key v1\0";
/// HKDF-SHA256 info for outer XChaCha20Poly1305 AEAD key.
pub const SF_OUTER_KEY_INFO: &[u8] = b"letmeknow sf outer key v1\0";
/// HKDF-SHA256 info for deterministic SIV-like nonce key.
pub const SF_NONCE_KEY_INFO: &[u8] = b"letmeknow sf nonce key v1\0";
/// SHA-256 domain prefix for `tag = SHA256(SF_TAG_DOMAIN || write_pk)`.
pub const SF_TAG_DOMAIN: &[u8] = b"letmeknow sf tag v1\0";
/// Outer AEAD AAD prefix for v1 and v2 envelopes.
pub const SF_ENVELOPE_DOMAIN: &[u8] = b"letmeknow sf envelope v1\0";
/// SHA-256 domain prefix for deterministic SIV-like 24-byte nonces.
pub const SF_DETNONCE_DOMAIN: &[u8] = b"letmeknow sf detnonce v1\0";
/// Ed25519 PUT write-authentication domain prefix (`SF_PUT_DOMAIN || tag || sha256(wire)`).
pub const SF_PUT_DOMAIN: &[u8] = b"letmeknow sf put v1\0";
/// HKDF-SHA256 salt for invite `join_req_tag` write key derivation.
pub const SF_JOIN_REQ_DOMAIN: &[u8] = b"letmeknow sf join req v1\0";
/// HKDF-SHA256 salt for invite `join_resp_tag` write key derivation.
pub const SF_JOIN_RESP_DOMAIN: &[u8] = b"letmeknow sf join resp v1\0";

// ── HTTP `/sf/1/*` header & bound constants ─────────────────────────────────────────────────────────────────

pub const HEADER_TAG: &str = "x-lmk-tag";
pub const HEADER_PK: &str = "x-lmk-pk";
pub const HEADER_SIG: &str = "x-lmk-sig";
pub const HEADER_STORE_EPOCH: &str = "x-lmk-store-epoch";
pub const HEADER_FULL: &str = "x-lmk-full";

/// Maximum body length of a binary `/sf/1/pull` response (`16 MiB + 128 KiB`).
pub const SF_PULL_MAX_BYTES: usize = (16 << 20) + (128 << 10);
/// Maximum items requested/returned in one `/sf/1/pull` page.
pub const SF_PULL_MAX_LIMIT: u32 = 1024;
/// Maximum unique tags in one `/sf/1/watch` request.
pub const SF_WATCH_MAX_TAGS: usize = 64;
/// Maximum hold timeout in milliseconds for one `/sf/1/watch` request.
pub const SF_WATCH_MAX_TIMEOUT_MS: u64 = 25_000;

// ── Envelope sizing, versions, and inner kinds ──────────────────────────────────────────────────────────────

/// Uniform 7-day dropbox TTL in seconds.
pub const SF_TTL_SECS: u64 = 7 * 86_400;

/// Outer envelope version `0x01` (symmetric group epoch key, deterministic SIV-like nonce).
pub const SF_VERSION_V1: u8 = 0x01;
/// Outer envelope version `0x02` (ephemeral X25519 DH, used on invite `join_req_tag` / `join_resp_tag`).
pub const SF_VERSION_V2: u8 = 0x02;

/// Total v1 framing overhead: `1` (ver) + `24` (nonce) + `16` (Poly1305 tag) + `1` (kind) + `4` (inner_len).
pub const SF_OVERHEAD_V1: usize = 46;
/// Total v2 framing overhead: `1` (ver) + `32` (eph_pk) + `24` (nonce) + `16` (Poly1305 tag) + `1` (kind) + `4` (inner_len).
pub const SF_OVERHEAD_V2: usize = 78;

/// Stepped wire bucket sizes (7 buckets, 4 KiB floor up to 16 MiB + 64 KiB ceiling for unified 16 MiB `MAX_MESSAGE`).
pub const SF_BUCKETS: [usize; 7] = [
    4 << 10,
    16 << 10,
    64 << 10,
    256 << 10,
    1 << 20,
    4 << 20,
    (16 << 20) + (64 << 10),
];

/// Inner kind 1: raw MLS `sealing` (`PrivateMessage || ed25519_sig(64B)`), group `tag_e`.
pub const SF_KIND_HELD_INLINE: u8 = 1;
// Inner kind 2 (`SF_KIND_SUMMARY`) was removed in 0.28; tag byte 2 remains unallocated so unknown kinds are ignored.
/// Inner kind 3: JSON `peer::Signed` over `peer::Intro` (`peer::INTRO`), group `tag_e`.
pub const SF_KIND_INTRO: u8 = 3;
/// Inner kind 4: JSON `EpochMoved`, group `tag_e`.
pub const SF_KIND_EPOCH_MOVED: u8 = 4;
/// Inner kind 5: JSON `peer::Join`, invite `join_req_tag`.
pub const SF_KIND_JOIN_REQUEST: u8 = 5;
/// Inner kind 6: JSON `Answer<peer::Admitted>`, invite `join_resp_tag`.
pub const SF_KIND_JOIN_RESPONSE: u8 = 6;

/// Minimum wire bucket for a v1 envelope carrying `inner_len` bytes, or `None` if it exceeds the top bucket.
pub fn canonical_bucket(inner_len: usize) -> Option<usize> {
    let needed = inner_len.checked_add(SF_OVERHEAD_V1)?;
    SF_BUCKETS.iter().copied().find(|&b| needed <= b)
}

/// Minimum wire bucket for a v2 envelope carrying `inner_len` bytes, or `None` if it exceeds the top bucket.
pub fn canonical_bucket_v2(inner_len: usize) -> Option<usize> {
    let needed = inner_len.checked_add(SF_OVERHEAD_V2)?;
    SF_BUCKETS.iter().copied().find(|&b| needed <= b)
}

/// Whether `len` is one of the valid stepped S&F bucket sizes.
pub fn is_valid_bucket(len: usize) -> bool {
    SF_BUCKETS.contains(&len)
}

// ── Tag & PUT authentication helpers ────────────────────────────────────────────────────────────────────────

/// Derives the 32-byte mailbox tag from an Ed25519 write public key: `SHA256(SF_TAG_DOMAIN || write_pk)`.
pub fn tag_from_pk(pk: &[u8; 32]) -> [u8; 32] {
    Sha256::new().chain_update(SF_TAG_DOMAIN).chain_update(pk).finalize().into()
}

/// Builds the exact 84-byte message signed for `POST /sf/1/put`: `SF_PUT_DOMAIN (20B) || tag (32B) || sha256 (32B)`.
pub fn put_sign_message(tag: &[u8; 32], sha256: &[u8; 32]) -> [u8; 84] {
    let mut msg = [0u8; 84];
    msg[..20].copy_from_slice(SF_PUT_DOMAIN);
    msg[20..52].copy_from_slice(tag);
    msg[52..84].copy_from_slice(sha256);
    msg
}

/// Signs a `POST /sf/1/put` upload for `tag` and raw envelope `wire`.
pub fn sign_put(write_sk: &SigningKey, tag: &[u8; 32], wire: &[u8]) -> [u8; 64] {
    let digest: [u8; 32] = Sha256::digest(wire).into();
    let msg = put_sign_message(tag, &digest);
    write_sk.sign(&msg).to_bytes()
}

/// Precomputes `(write_pk, put_sig)` for `POST /sf/1/put` so callers (such as durable outboxes)
/// can retry uploads without retaining `write_sk`.
pub fn put_signature_bytes(write_sk: &SigningKey, tag: &[u8; 32], wire: &[u8]) -> ([u8; 32], [u8; 64]) {
    (write_sk.verifying_key().to_bytes(), sign_put(write_sk, tag, wire))
}

/// Verifies a `POST /sf/1/put` signature and `tag == tag_from_pk(pk)` strictly.
pub fn verify_put(pk: &[u8; 32], tag: &[u8; 32], sha256: &[u8; 32], sig: &[u8; 64]) -> bool {
    if tag_from_pk(pk) != *tag {
        return false;
    }
    let Ok(vk) = VerifyingKey::from_bytes(pk) else {
        return false;
    };
    let sig = Signature::from_bytes(sig);
    vk.verify_strict(&put_sign_message(tag, sha256), &sig).is_ok()
}

// ── Per-epoch CarrierKeys & invite channel write keys ───────────────────────────────────────────────────────

/// Per-epoch Store-and-Forward keys derived from one MLS exporter call (`CARRIER_LABEL`) via HKDF-SHA256.
#[derive(Clone)]
pub struct CarrierKeys {
    pub write_sk: SigningKey,
    pub write_pk: [u8; 32],
    pub tag: [u8; 32],
    pub outer_aead_key: [u8; 32],
    pub nonce_key: [u8; 32],
}

impl Drop for CarrierKeys {
    fn drop(&mut self) {
        self.outer_aead_key.zeroize();
        self.nonce_key.zeroize();
    }
}

impl fmt::Debug for CarrierKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CarrierKeys")
            .field("write_pk", &hex::encode(self.write_pk))
            .field("tag", &hex::encode(self.tag))
            .finish_non_exhaustive()
    }
}

impl CarrierKeys {
    /// Derives `CarrierKeys` from a 32-byte MLS exporter secret (`CARRIER_LABEL`).
    pub fn from_ikm(ikm: &[u8; 32]) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(SF_HKDF_SALT), ikm);
        let mut write_seed = Zeroizing::new([0u8; 32]);
        hk.expand(SF_WRITE_KEY_INFO, &mut *write_seed).expect("32-byte HKDF expand");
        let write_sk = SigningKey::from_bytes(&write_seed);
        let write_pk = write_sk.verifying_key().to_bytes();
        let tag = tag_from_pk(&write_pk);
        let mut outer_aead_key = [0u8; 32];
        hk.expand(SF_OUTER_KEY_INFO, &mut outer_aead_key).expect("32-byte HKDF expand");
        let mut nonce_key = [0u8; 32];
        hk.expand(SF_NONCE_KEY_INFO, &mut nonce_key).expect("32-byte HKDF expand");
        CarrierKeys { write_sk, write_pk, tag, outer_aead_key, nonce_key }
    }
}

/// Write-authentication keys and tag for an invite rendezvous channel (`join_req_tag` or `join_resp_tag`).
#[derive(Clone)]
pub struct InviteChannelKeys {
    pub write_sk: SigningKey,
    pub write_pk: [u8; 32],
    pub tag: [u8; 32],
}

impl fmt::Debug for InviteChannelKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteChannelKeys")
            .field("write_pk", &hex::encode(self.write_pk))
            .field("tag", &hex::encode(self.tag))
            .finish_non_exhaustive()
    }
}

fn derive_channel_keys(salt: &[u8], ikm: &[u8]) -> InviteChannelKeys {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut seed = Zeroizing::new([0u8; 32]);
    hk.expand(SF_WRITE_KEY_INFO, &mut *seed).expect("32-byte HKDF expand");
    let write_sk = SigningKey::from_bytes(&seed);
    let write_pk = write_sk.verifying_key().to_bytes();
    let tag = tag_from_pk(&write_pk);
    InviteChannelKeys { write_sk, write_pk, tag }
}

/// Derives `join_req_tag` and its Ed25519 write key from `(gid, invite_hash)`.
pub fn join_req_keys(gid: &[u8; 16], invite_hash: &[u8; 32]) -> InviteChannelKeys {
    let mut ikm = [0u8; 48];
    ikm[..16].copy_from_slice(gid);
    ikm[16..48].copy_from_slice(invite_hash);
    derive_channel_keys(SF_JOIN_REQ_DOMAIN, &ikm)
}

/// Derives `join_resp_tag` and its Ed25519 write key from `(gid, invite_hash, joiner_eph_pk)`.
pub fn join_resp_keys(gid: &[u8; 16], invite_hash: &[u8; 32], joiner_eph_pk: &[u8; 32]) -> InviteChannelKeys {
    let mut ikm = [0u8; 80];
    ikm[..16].copy_from_slice(gid);
    ikm[16..48].copy_from_slice(invite_hash);
    ikm[48..80].copy_from_slice(joiner_eph_pk);
    derive_channel_keys(SF_JOIN_RESP_DOMAIN, &ikm)
}

// ── X25519 helpers (using `getrandom` via `crate::random` to avoid `rand_core` skew) ────────────────────────

/// Generates a fresh X25519 `(secret_key_bytes, public_key_bytes)` pair with zeroizing secret bytes.
pub fn x25519_keypair() -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    let sk_bytes = Zeroizing::new(random::<32>());
    let pk_bytes = x25519_public(&sk_bytes);
    (sk_bytes, pk_bytes)
}

/// Computes the X25519 public key bytes corresponding to `sk`.
pub fn x25519_public(sk: &[u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(*sk);
    PublicKey::from(&secret).to_bytes()
}

/// Whether `pk` is a contributory (non-low-order) X25519 public key.
pub fn is_valid_x25519_public(pk: &[u8; 32]) -> bool {
    StaticSecret::from([1u8; 32]).diffie_hellman(&PublicKey::from(*pk)).was_contributory()
}

// ── EnvelopeV1 (group epoch boxes) ──────────────────────────────────────────────────────────────────────────

fn aad_v1(tag: &[u8; 32], bucket: usize) -> Vec<u8> {
    let mut aad = Vec::with_capacity(SF_ENVELOPE_DOMAIN.len() + 1 + 32 + 4);
    aad.extend_from_slice(SF_ENVELOPE_DOMAIN);
    aad.push(SF_VERSION_V1);
    aad.extend_from_slice(tag);
    aad.extend_from_slice(&(bucket as u32).to_be_bytes());
    aad
}

fn detnonce(nonce_key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> [u8; 24] {
    let digest = Sha256::new()
        .chain_update(SF_DETNONCE_DOMAIN)
        .chain_update(nonce_key)
        .chain_update(aad)
        .chain_update(plaintext)
        .finalize();
    digest[..24].try_into().expect("sha256 >= 24 bytes")
}

/// Seals `(kind, inner)` into a canonical stepped-bucket v1 envelope using a deterministic SIV-like nonce.
///
/// Re-sealing the same `(tag, outer_aead_key, nonce_key, kind, inner)` produces byte-identical ciphertext,
/// enabling idempotent server `(tag, sha256)` deduplication with zero nonce-reuse risk.
pub fn seal_v1(
    tag: &[u8; 32],
    outer_aead_key: &[u8; 32],
    nonce_key: &[u8; 32],
    kind: u8,
    inner: &[u8],
) -> Result<Vec<u8>> {
    let bucket = canonical_bucket(inner.len()).context("payload exceeds maximum S&F v1 bucket")?;
    let pt_len = bucket - 41;
    let mut plaintext = Zeroizing::new(vec![0u8; pt_len]);
    plaintext[0] = kind;
    plaintext[1..5].copy_from_slice(&(inner.len() as u32).to_be_bytes());
    plaintext[5..5 + inner.len()].copy_from_slice(inner);

    let aad = aad_v1(tag, bucket);
    let nonce = detnonce(nonce_key, &aad, &plaintext);
    let ct = XChaCha20Poly1305::new(outer_aead_key.into())
        .encrypt((&nonce).into(), Payload { msg: plaintext.as_slice(), aad: &aad })
        .map_err(|_| anyhow::anyhow!("S&F v1 envelope encryption failed"))?;

    let mut wire = Vec::with_capacity(bucket);
    wire.push(SF_VERSION_V1);
    wire.extend_from_slice(&nonce);
    wire.extend_from_slice(&ct);
    debug_assert_eq!(wire.len(), bucket);
    Ok(wire)
}

/// Opens and validates a v1 envelope, checking bucket membership, AEAD authentication, canonical minimal bucket,
/// and all-zero padding. Returns `(kind, inner)`.
pub fn open_v1(tag: &[u8; 32], outer_aead_key: &[u8; 32], wire: &[u8]) -> Result<(u8, Vec<u8>)> {
    let bucket = wire.len();
    ensure!(is_valid_bucket(bucket), "invalid S&F envelope bucket size {bucket}");
    ensure!(wire[0] == SF_VERSION_V1, "unsupported S&F v1 envelope version {}", wire[0]);
    let nonce: &[u8; 24] = wire[1..25].try_into()?;
    let aad = aad_v1(tag, bucket);
    let plaintext = Zeroizing::new(
        XChaCha20Poly1305::new(outer_aead_key.into())
            .decrypt(nonce.into(), Payload { msg: &wire[25..], aad: &aad })
            .map_err(|_| anyhow::anyhow!("invalid S&F v1 envelope authentication"))?,
    );
    ensure!(plaintext.len() >= 5, "truncated S&F plaintext");
    let kind = plaintext[0];
    let inner_len = u32::from_be_bytes(plaintext[1..5].try_into()?) as usize;
    ensure!(inner_len <= plaintext.len() - 5, "invalid S&F inner length");
    ensure!(canonical_bucket(inner_len) == Some(bucket), "noncanonical S&F v1 envelope bucket");
    ensure!(plaintext[5 + inner_len..].iter().all(|&b| b == 0), "nonzero S&F v1 envelope padding");
    Ok((kind, plaintext[5..5 + inner_len].to_vec()))
}

// ── EnvelopeV2 (ephemeral X25519 invite-channel boxes) ──────────────────────────────────────────────────────

fn aad_v2(tag: &[u8; 32], eph_pk: &[u8; 32], bucket: usize) -> Vec<u8> {
    let mut aad = Vec::with_capacity(SF_ENVELOPE_DOMAIN.len() + 1 + 32 + 32 + 4);
    aad.extend_from_slice(SF_ENVELOPE_DOMAIN);
    aad.push(SF_VERSION_V2);
    aad.extend_from_slice(tag);
    aad.extend_from_slice(eph_pk);
    aad.extend_from_slice(&(bucket as u32).to_be_bytes());
    aad
}

fn derive_v2_keys(
    shared: &[u8; 32],
    tag: &[u8; 32],
    eph_pk: &[u8; 32],
    recipient_pk: &[u8; 32],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let hk = Hkdf::<Sha256>::new(Some(SF_HKDF_SALT), shared);
    let mut info_aead = Vec::with_capacity(SF_OUTER_KEY_INFO.len() + 96);
    info_aead.extend_from_slice(SF_OUTER_KEY_INFO);
    info_aead.extend_from_slice(tag);
    info_aead.extend_from_slice(eph_pk);
    info_aead.extend_from_slice(recipient_pk);

    let mut info_nonce = Vec::with_capacity(SF_NONCE_KEY_INFO.len() + 96);
    info_nonce.extend_from_slice(SF_NONCE_KEY_INFO);
    info_nonce.extend_from_slice(tag);
    info_nonce.extend_from_slice(eph_pk);
    info_nonce.extend_from_slice(recipient_pk);

    let mut aead_key = Zeroizing::new([0u8; 32]);
    let mut nonce_key = Zeroizing::new([0u8; 32]);
    hk.expand(&info_aead, &mut *aead_key).expect("32-byte HKDF expand");
    hk.expand(&info_nonce, &mut *nonce_key).expect("32-byte HKDF expand");
    (aead_key, nonce_key)
}

fn seal_v2_with_key_inner(
    tag: &[u8; 32],
    recipient_pk: &[u8; 32],
    eph_sk: &[u8; 32],
    kind: u8,
    inner: &[u8],
    random_nonce: bool,
) -> Result<Vec<u8>> {
    let bucket = canonical_bucket_v2(inner.len()).context("payload exceeds maximum S&F v2 bucket")?;
    let secret = StaticSecret::from(*eph_sk);
    let eph_pk = PublicKey::from(&secret).to_bytes();
    let shared = secret.diffie_hellman(&PublicKey::from(*recipient_pk));
    ensure!(shared.was_contributory(), "low-order X25519 recipient key");

    let (aead_key, nonce_key) = derive_v2_keys(shared.as_bytes(), tag, &eph_pk, recipient_pk);
    let pt_len = bucket - 73;
    let mut plaintext = Zeroizing::new(vec![0u8; pt_len]);
    plaintext[0] = kind;
    plaintext[1..5].copy_from_slice(&(inner.len() as u32).to_be_bytes());
    plaintext[5..5 + inner.len()].copy_from_slice(inner);

    let aad = aad_v2(tag, &eph_pk, bucket);
    let nonce: [u8; 24] = if random_nonce { random() } else { detnonce(&nonce_key, &aad, &plaintext) };
    let ct = XChaCha20Poly1305::new((&*aead_key).into())
        .encrypt((&nonce).into(), Payload { msg: plaintext.as_slice(), aad: &aad })
        .map_err(|_| anyhow::anyhow!("S&F v2 envelope encryption failed"))?;

    let mut wire = Vec::with_capacity(bucket);
    wire.push(SF_VERSION_V2);
    wire.extend_from_slice(&eph_pk);
    wire.extend_from_slice(&nonce);
    wire.extend_from_slice(&ct);
    debug_assert_eq!(wire.len(), bucket);
    Ok(wire)
}

/// Seals `(kind, inner)` into a canonical stepped-bucket v2 envelope using a caller-supplied X25519 ephemeral secret
/// key `eph_sk` and deterministic nonce.
pub fn seal_v2_with_key(
    tag: &[u8; 32],
    recipient_pk: &[u8; 32],
    eph_sk: &[u8; 32],
    kind: u8,
    inner: &[u8],
) -> Result<Vec<u8>> {
    seal_v2_with_key_inner(tag, recipient_pk, eph_sk, kind, inner, false)
}

/// Seals `(kind, inner)` into a canonical stepped-bucket v2 envelope using `eph_sk` and a fresh random 24-byte
/// XChaCha20-Poly1305 nonce so retry uploads obtain a fresh `sha256` / `seq` past carrier `(tag, sha256)` dedup.
pub fn seal_v2_with_key_random_nonce(
    tag: &[u8; 32],
    recipient_pk: &[u8; 32],
    eph_sk: &[u8; 32],
    kind: u8,
    inner: &[u8],
) -> Result<Vec<u8>> {
    seal_v2_with_key_inner(tag, recipient_pk, eph_sk, kind, inner, true)
}

/// Seals `(kind, inner)` into a canonical stepped-bucket v2 envelope with a freshly generated ephemeral X25519 key.
/// Returns `(wire, eph_pk)`.
pub fn seal_v2(
    tag: &[u8; 32],
    recipient_pk: &[u8; 32],
    kind: u8,
    inner: &[u8],
) -> Result<(Vec<u8>, [u8; 32])> {
    let (eph_sk, eph_pk) = x25519_keypair();
    let wire = seal_v2_with_key(tag, recipient_pk, &eph_sk, kind, inner)?;
    Ok((wire, eph_pk))
}

/// Opens and validates a v2 envelope using `recipient_sk`, returning `(kind, inner, sender_eph_pk)`.
pub fn open_v2(tag: &[u8; 32], recipient_sk: &[u8; 32], wire: &[u8]) -> Result<(u8, Vec<u8>, [u8; 32])> {
    let bucket = wire.len();
    ensure!(is_valid_bucket(bucket), "invalid S&F envelope bucket size {bucket}");
    ensure!(wire[0] == SF_VERSION_V2, "unsupported S&F v2 envelope version {}", wire[0]);
    let eph_pk: [u8; 32] = wire[1..33].try_into()?;
    let nonce: &[u8; 24] = wire[33..57].try_into()?;
    let secret = StaticSecret::from(*recipient_sk);
    let recipient_pk = PublicKey::from(&secret).to_bytes();
    let shared = secret.diffie_hellman(&PublicKey::from(eph_pk));
    ensure!(shared.was_contributory(), "low-order X25519 ephemeral key");

    let (aead_key, _) = derive_v2_keys(shared.as_bytes(), tag, &eph_pk, &recipient_pk);
    let aad = aad_v2(tag, &eph_pk, bucket);
    let plaintext = Zeroizing::new(
        XChaCha20Poly1305::new((&*aead_key).into())
            .decrypt(nonce.into(), Payload { msg: &wire[57..], aad: &aad })
            .map_err(|_| anyhow::anyhow!("invalid S&F v2 envelope authentication"))?,
    );
    ensure!(plaintext.len() >= 5, "truncated S&F v2 plaintext");
    let kind = plaintext[0];
    let inner_len = u32::from_be_bytes(plaintext[1..5].try_into()?) as usize;
    ensure!(inner_len <= plaintext.len() - 5, "invalid S&F v2 inner length");
    ensure!(canonical_bucket_v2(inner_len) == Some(bucket), "noncanonical S&F v2 envelope bucket");
    ensure!(plaintext[5 + inner_len..].iter().all(|&b| b == 0), "nonzero S&F v2 envelope padding");
    Ok((kind, plaintext[5..5 + inner_len].to_vec(), eph_pk))
}

// ── Shared `/sf/1/{put,pull,watch}` HTTP wire types & binary pull framing ───────────────────────────────────

fn deserialize_hex32<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    struct Hex32Visitor;
    impl<'de> Visitor<'de> for Hex32Visitor {
        type Value = String;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("64 lowercase hex characters")
        }
        fn visit_str<E: DeError>(self, v: &str) -> Result<Self::Value, E> {
            if v.len() == 64 && v.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                Ok(v.to_owned())
            } else {
                Err(E::custom("expected 64 lowercase hex characters"))
            }
        }
    }
    d.deserialize_str(Hex32Visitor)
}

fn deserialize_bounded_watch_list<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Vec<T>, D::Error> {
    struct BoundedList<T>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for BoundedList<T> {
        type Value = Vec<T>;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            write!(f, "a list of at most {SF_WATCH_MAX_TAGS} items")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut items = Vec::new();
            while items.len() < SF_WATCH_MAX_TAGS {
                let Some(item) = seq.next_element()? else {
                    return Ok(items);
                };
                items.push(item);
            }
            if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                return Err(DeError::custom("watch tag limit exceeded"));
            }
            Ok(items)
        }
    }
    d.deserialize_seq(BoundedList::<T>(PhantomData))
}

/// JSON response for `POST /sf/1/put`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutResponse {
    pub seq: u64,
    #[serde(deserialize_with = "deserialize_hex32")]
    pub sha256: String,
}

/// JSON request for `POST /sf/1/pull`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullRequest {
    #[serde(deserialize_with = "deserialize_hex32")]
    pub tag: String,
    pub after: u64,
    pub limit: u32,
}

/// One watched tag cursor in `WatchRequest`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchTag {
    #[serde(deserialize_with = "deserialize_hex32")]
    pub tag: String,
    pub after: u64,
}

/// JSON request for `POST /sf/1/watch`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchRequest {
    #[serde(deserialize_with = "deserialize_bounded_watch_list")]
    pub tags: Vec<WatchTag>,
    pub timeout_ms: u64,
}

/// One ready tag entry in `WatchResponse`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchReady {
    #[serde(deserialize_with = "deserialize_hex32")]
    pub tag: String,
    pub head: u64,
}

/// JSON response for `POST /sf/1/watch`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchResponse {
    #[serde(deserialize_with = "deserialize_bounded_watch_list")]
    pub ready: Vec<WatchReady>,
}

/// Encodes a binary `/sf/1/pull` response: `next_seq(8B BE) || has_more(1B) || [seq(8B BE) || len(4B BE) || wire]*`.
pub fn encode_pull_response(next_seq: u64, has_more: bool, items: &[(u64, &[u8])]) -> Result<Vec<u8>> {
    ensure!(items.len() <= SF_PULL_MAX_LIMIT as usize, "pull response exceeds {SF_PULL_MAX_LIMIT} items");
    let total = items.iter().try_fold(9usize, |acc, &(_, wire)| -> Result<usize> {
        ensure!(is_valid_bucket(wire.len()), "pull response item length {} is not a valid S&F bucket", wire.len());
        let item_len = wire.len().checked_add(12).context("pull response item length overflow")?;
        acc.checked_add(item_len).context("pull response total length overflow")
    })?;
    ensure!(total <= SF_PULL_MAX_BYTES, "pull response exceeds {SF_PULL_MAX_BYTES} bytes");

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&next_seq.to_be_bytes());
    out.push(u8::from(has_more));
    for &(seq, wire) in items {
        let len = u32::try_from(wire.len()).context("pull item length exceeds u32")?;
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(wire);
    }
    Ok(out)
}

/// One `(seq, wire)` item decoded from a binary `/sf/1/pull` response.
pub type PullItem = (u64, Vec<u8>);

/// Decodes and strictly validates a binary `/sf/1/pull` response (`<= SF_PULL_MAX_BYTES`), returning
/// `(next_seq, has_more, items)`.
pub fn decode_pull_response(bytes: &[u8]) -> Result<(u64, bool, Vec<PullItem>)> {
    ensure!(bytes.len() <= SF_PULL_MAX_BYTES, "pull response exceeds {SF_PULL_MAX_BYTES} bytes");
    ensure!(bytes.len() >= 9, "truncated pull response header");
    let next_seq = u64::from_be_bytes(bytes[..8].try_into()?);
    let has_more = match bytes[8] {
        0 => false,
        1 => true,
        flag => bail!("invalid pull response has_more flag {flag}"),
    };
    let mut rest = &bytes[9..];
    let mut items = Vec::new();
    let mut prev_seq = 0u64;
    while !rest.is_empty() {
        ensure!(items.len() < SF_PULL_MAX_LIMIT as usize, "pull response exceeds {SF_PULL_MAX_LIMIT} items");
        ensure!(rest.len() >= 12, "truncated pull response item header");
        let seq = u64::from_be_bytes(rest[..8].try_into()?);
        let len = u32::from_be_bytes(rest[8..12].try_into()?) as usize;
        rest = &rest[12..];
        ensure!(seq > prev_seq, "pull response item sequence {seq} must be positive and strictly increasing");
        ensure!(seq <= next_seq, "pull response item sequence {seq} exceeds next_seq {next_seq}");
        ensure!(is_valid_bucket(len), "pull response item length {len} is not a valid S&F bucket");
        ensure!(rest.len() >= len, "truncated pull response item body");
        items.push((seq, rest[..len].to_vec()));
        rest = &rest[len..];
        prev_seq = seq;
    }
    ensure!(!has_more || (!items.is_empty() && next_seq > 0), "pull response sets has_more without progress");
    Ok((next_seq, has_more, items))
}

// ── Inner S&F control structs ───────────────────────────────────────────────────────────────────────────────

/// Advisory wakeup hint (`SF_KIND_EPOCH_MOVED`) posted to `tag_e` after committing `e -> e+1`.
/// Receivers verify `head.verify(&service_key)` before polling Plane 1.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochMoved {
    pub epoch: u64,
    pub head: Head,
}

/// Response carried inside `SF_KIND_JOIN_RESPONSE` on `join_resp_tag`.
pub type SfJoinResponse = crate::Answer<crate::peer::Admitted>;

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn domain_separation_strings_are_distinct() {
        let domains: &[&[u8]] = &[
            CARRIER_LABEL.as_bytes(),
            SF_HKDF_SALT,
            SF_WRITE_KEY_INFO,
            SF_OUTER_KEY_INFO,
            SF_NONCE_KEY_INFO,
            SF_TAG_DOMAIN,
            SF_ENVELOPE_DOMAIN,
            SF_DETNONCE_DOMAIN,
            SF_PUT_DOMAIN,
            SF_JOIN_REQ_DOMAIN,
            SF_JOIN_RESP_DOMAIN,
            crate::group::DEVICE,
            crate::group::LEAVE,
            crate::held::SEALING,
            crate::peer::INTRO,
        ];
        let unique: BTreeSet<&[u8]> = domains.iter().copied().collect();
        assert_eq!(unique.len(), domains.len());
    }

    #[test]
    fn bucket_boundaries_and_max_message_fit() {
        assert_eq!(canonical_bucket(0), Some(4 << 10));
        assert_eq!(canonical_bucket((4 << 10) - SF_OVERHEAD_V1), Some(4 << 10));
        assert_eq!(canonical_bucket((4 << 10) - SF_OVERHEAD_V1 + 1), Some(16 << 10));
        // Unified 16 MiB MAX_MESSAGE fits cleanly in the top bucket (16 MiB + 64 KiB).
        assert_eq!(canonical_bucket(16 << 20), Some((16 << 20) + (64 << 10)));
        assert_eq!(canonical_bucket((16 << 20) + (64 << 10) - SF_OVERHEAD_V1), Some((16 << 20) + (64 << 10)));
        assert_eq!(canonical_bucket((16 << 20) + (64 << 10) - SF_OVERHEAD_V1 + 1), None);

        assert_eq!(canonical_bucket_v2(0), Some(4 << 10));
        assert_eq!(canonical_bucket_v2((4 << 10) - SF_OVERHEAD_V2), Some(4 << 10));
        assert_eq!(canonical_bucket_v2((4 << 10) - SF_OVERHEAD_V2 + 1), Some(16 << 10));
        assert_eq!(canonical_bucket_v2((16 << 20) + (64 << 10) - SF_OVERHEAD_V2 + 1), None);
    }

    #[test]
    fn carrier_keys_and_put_auth_round_trip() {
        let keys = CarrierKeys::from_ikm(&[0x42; 32]);
        assert_eq!(keys.tag, tag_from_pk(&keys.write_pk));
        assert_ne!(keys.outer_aead_key, keys.nonce_key);
        assert_ne!(keys.outer_aead_key, keys.write_pk);
        assert_ne!(keys.tag, keys.write_pk);

        let wire = seal_v1(&keys.tag, &keys.outer_aead_key, &keys.nonce_key, SF_KIND_HELD_INLINE, b"hello").unwrap();
        let sha: [u8; 32] = Sha256::digest(&wire).into();
        let sig = sign_put(&keys.write_sk, &keys.tag, &wire);
        assert!(verify_put(&keys.write_pk, &keys.tag, &sha, &sig));
        let (pre_pk, pre_sig) = put_signature_bytes(&keys.write_sk, &keys.tag, &wire);
        assert_eq!((pre_pk, pre_sig), (keys.write_pk, sig));
        assert!(verify_put(&pre_pk, &keys.tag, &sha, &pre_sig));

        // Tampering tag, sha, pk, or sig fails verification.
        let mut bad_tag = keys.tag;
        bad_tag[0] ^= 1;
        assert!(!verify_put(&keys.write_pk, &bad_tag, &sha, &sig));
        let mut bad_sha = sha;
        bad_sha[0] ^= 1;
        assert!(!verify_put(&keys.write_pk, &keys.tag, &bad_sha, &sig));
        let mut bad_sig = sig;
        bad_sig[0] ^= 1;
        assert!(!verify_put(&keys.write_pk, &keys.tag, &sha, &bad_sig));
    }

    #[test]
    fn envelope_v1_is_deterministic_and_fail_closed() {
        let keys = CarrierKeys::from_ikm(&[0x11; 32]);
        let wire1 = seal_v1(&keys.tag, &keys.outer_aead_key, &keys.nonce_key, SF_KIND_INTRO, b"payload").unwrap();
        let wire2 = seal_v1(&keys.tag, &keys.outer_aead_key, &keys.nonce_key, SF_KIND_INTRO, b"payload").unwrap();
        assert_eq!(wire1, wire2, "deterministic SIV-like nonce gives byte-identical ciphertext for dedup");
        assert_eq!(wire1.len(), 4 << 10);

        let (kind, inner) = open_v1(&keys.tag, &keys.outer_aead_key, &wire1).unwrap();
        assert_eq!((kind, inner.as_slice()), (SF_KIND_INTRO, b"payload".as_slice()));

        // Different payload -> different nonce.
        let wire3 = seal_v1(&keys.tag, &keys.outer_aead_key, &keys.nonce_key, SF_KIND_INTRO, b"payload2").unwrap();
        assert_ne!(&wire1[1..25], &wire3[1..25]);

        // Cross-tag replay rejected.
        let other = CarrierKeys::from_ikm(&[0x22; 32]);
        assert!(open_v1(&other.tag, &keys.outer_aead_key, &wire1).is_err());
        assert!(open_v1(&keys.tag, &other.outer_aead_key, &wire1).is_err());

        // Non-bucket size rejected.
        assert!(open_v1(&keys.tag, &keys.outer_aead_key, &wire1[..4095]).is_err());

        // Non-canonical bucket (small payload placed into 16 KiB bucket) rejected.
        let big_bucket = 16 << 10;
        let mut pt = vec![0u8; big_bucket - 41];
        pt[0] = SF_KIND_INTRO;
        pt[1..5].copy_from_slice(&4u32.to_be_bytes());
        pt[5..9].copy_from_slice(b"tiny");
        let aad = aad_v1(&keys.tag, big_bucket);
        let nonce = detnonce(&keys.nonce_key, &aad, &pt);
        let ct = XChaCha20Poly1305::new((&keys.outer_aead_key).into()).encrypt((&nonce).into(), Payload { msg: &pt, aad: &aad }).unwrap();
        let noncanonical = [&[SF_VERSION_V1][..], &nonce, &ct].concat();
        assert!(open_v1(&keys.tag, &keys.outer_aead_key, &noncanonical).unwrap_err().to_string().contains("noncanonical"));

        // Non-zero padding rejected.
        let bucket = 4 << 10;
        let mut pt = vec![0u8; bucket - 41];
        pt[0] = SF_KIND_INTRO;
        pt[1..5].copy_from_slice(&4u32.to_be_bytes());
        pt[5..9].copy_from_slice(b"tiny");
        pt[20] = 1;
        let aad = aad_v1(&keys.tag, bucket);
        let nonce = detnonce(&keys.nonce_key, &aad, &pt);
        let ct = XChaCha20Poly1305::new((&keys.outer_aead_key).into()).encrypt((&nonce).into(), Payload { msg: &pt, aad: &aad }).unwrap();
        let bad_pad = [&[SF_VERSION_V1][..], &nonce, &ct].concat();
        assert!(open_v1(&keys.tag, &keys.outer_aead_key, &bad_pad).unwrap_err().to_string().contains("nonzero"));
    }

    #[test]
    fn envelope_v2_and_invite_channels_round_trip() {
        let gid = [0xaa; 16];
        let invite_hash = [0xbb; 32];
        let (invite_sk, invite_pk) = x25519_keypair();
        let (joiner_sk, joiner_pk) = x25519_keypair();

        let req_ch = join_req_keys(&gid, &invite_hash);
        let resp_ch = join_resp_keys(&gid, &invite_hash, &joiner_pk);
        assert_ne!(req_ch.tag, resp_ch.tag);
        assert_eq!(req_ch.tag, tag_from_pk(&req_ch.write_pk));
        assert_eq!(resp_ch.tag, tag_from_pk(&resp_ch.write_pk));

        // Joiner -> Admitter on join_req_tag.
        let req_wire = seal_v2_with_key(&req_ch.tag, &invite_pk, &joiner_sk, SF_KIND_JOIN_REQUEST, b"join-req").unwrap();
        assert_eq!(req_wire.len(), 4 << 10);
        let (kind, inner, sender_pk) = open_v2(&req_ch.tag, &invite_sk, &req_wire).unwrap();
        assert_eq!((kind, inner.as_slice(), sender_pk), (SF_KIND_JOIN_REQUEST, b"join-req".as_slice(), joiner_pk));

        // Wrong tag or wrong key fails.
        assert!(open_v2(&resp_ch.tag, &invite_sk, &req_wire).is_err());
        assert!(open_v2(&req_ch.tag, &joiner_sk, &req_wire).is_err());

        // Low-order RFC 7748 points (all-zero, [1, 0..], and order-8 point 0xe0eb7a7c...) are rejected on both seal_v2 and open_v2.
        let low_order_1 = {
            let mut p = [0u8; 32];
            p[0] = 1;
            p
        };
        let low_order_8: [u8; 32] = hex::decode("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
            .unwrap()
            .try_into()
            .unwrap();
        for bad_pk in [[0u8; 32], low_order_1, low_order_8] {
            assert!(seal_v2(&req_ch.tag, &bad_pk, SF_KIND_JOIN_REQUEST, b"x").is_err());
            let mut forged = vec![0u8; 4 << 10];
            forged[0] = SF_VERSION_V2;
            forged[1..33].copy_from_slice(&bad_pk);
            assert!(open_v2(&req_ch.tag, &invite_sk, &forged).unwrap_err().to_string().contains("low-order"));
        }

        // Non-canonical v2 bucket rejected.
        let secret = StaticSecret::from(*joiner_sk);
        let shared = secret.diffie_hellman(&PublicKey::from(invite_pk));
        let (aead_key, nonce_key) = derive_v2_keys(shared.as_bytes(), &req_ch.tag, &joiner_pk, &invite_pk);
        let big_bucket = 16 << 10;
        let mut pt = vec![0u8; big_bucket - 73];
        pt[0] = SF_KIND_JOIN_REQUEST;
        pt[1..5].copy_from_slice(&4u32.to_be_bytes());
        pt[5..9].copy_from_slice(b"tiny");
        let aad = aad_v2(&req_ch.tag, &joiner_pk, big_bucket);
        let nonce = detnonce(&nonce_key, &aad, &pt);
        let ct = XChaCha20Poly1305::new((&*aead_key).into()).encrypt((&nonce).into(), Payload { msg: &pt, aad: &aad }).unwrap();
        let noncanonical = [&[SF_VERSION_V2][..], &joiner_pk, &nonce, &ct].concat();
        assert!(open_v2(&req_ch.tag, &invite_sk, &noncanonical).unwrap_err().to_string().contains("noncanonical"));

        // Non-zero v2 padding rejected.
        let bucket = 4 << 10;
        let mut pt = vec![0u8; bucket - 73];
        pt[0] = SF_KIND_JOIN_REQUEST;
        pt[1..5].copy_from_slice(&4u32.to_be_bytes());
        pt[5..9].copy_from_slice(b"tiny");
        pt[20] = 0x55;
        let aad = aad_v2(&req_ch.tag, &joiner_pk, bucket);
        let nonce = detnonce(&nonce_key, &aad, &pt);
        let ct = XChaCha20Poly1305::new((&*aead_key).into()).encrypt((&nonce).into(), Payload { msg: &pt, aad: &aad }).unwrap();
        let bad_pad = [&[SF_VERSION_V2][..], &joiner_pk, &nonce, &ct].concat();
        assert!(open_v2(&req_ch.tag, &invite_sk, &bad_pad).unwrap_err().to_string().contains("nonzero"));

        // Admitter -> Joiner on join_resp_tag using fresh ephemeral key.
        let (resp_wire, reply_pk) = seal_v2(&resp_ch.tag, &sender_pk, SF_KIND_JOIN_RESPONSE, b"welcome").unwrap();
        let (kind, inner, opened_reply_pk) = open_v2(&resp_ch.tag, &joiner_sk, &resp_wire).unwrap();
        assert_eq!((kind, inner.as_slice(), opened_reply_pk), (SF_KIND_JOIN_RESPONSE, b"welcome".as_slice(), reply_pk));
    }

    #[test]
    fn http_wire_types_and_pull_framing_round_trip() {
        let put_resp = PutResponse { seq: 42, sha256: "ab".repeat(32) };
        assert_eq!(serde_json::from_slice::<PutResponse>(&serde_json::to_vec(&put_resp).unwrap()).unwrap(), put_resp);
        let pull_req = PullRequest { tag: "cd".repeat(32), after: 10, limit: 256 };
        assert_eq!(serde_json::from_slice::<PullRequest>(&serde_json::to_vec(&pull_req).unwrap()).unwrap(), pull_req);
        let watch_req = WatchRequest {
            tags: vec![WatchTag { tag: "ef".repeat(32), after: 5 }],
            timeout_ms: SF_WATCH_MAX_TIMEOUT_MS,
        };
        assert_eq!(serde_json::from_slice::<WatchRequest>(&serde_json::to_vec(&watch_req).unwrap()).unwrap(), watch_req);
        let watch_resp = WatchResponse { ready: vec![WatchReady { tag: "ef".repeat(32), head: 7 }] };
        assert_eq!(serde_json::from_slice::<WatchResponse>(&serde_json::to_vec(&watch_resp).unwrap()).unwrap(), watch_resp);

        // Bounded deserialization rejects > SF_WATCH_MAX_TAGS (65 items) during serde_json::from_str.
        let tag64 = "aa".repeat(32);
        let too_many_req = format!(
            r#"{{"tags":[{}],"timeout_ms":1000}}"#,
            (0..=SF_WATCH_MAX_TAGS).map(|i| format!(r#"{{"tag":"{tag64}","after":{i}}}"#)).collect::<Vec<_>>().join(",")
        );
        assert!(serde_json::from_str::<WatchRequest>(&too_many_req).is_err(), "65 watch tags must fail deserialization");
        let too_many_resp = format!(
            r#"{{"ready":[{}]}}"#,
            (0..=SF_WATCH_MAX_TAGS).map(|i| format!(r#"{{"tag":"{tag64}","head":{i}}}"#)).collect::<Vec<_>>().join(",")
        );
        assert!(serde_json::from_str::<WatchResponse>(&too_many_resp).is_err(), "65 watch ready entries must fail deserialization");

        // Invalid hex strings (uppercase, short, oversized, non-hex) are rejected at deserialization.
        for bad_hex in ["AB".repeat(32), "ab".repeat(31), "ab".repeat(33), "zz".repeat(32)] {
            assert!(serde_json::from_str::<PutResponse>(&format!(r#"{{"seq":1,"sha256":"{bad_hex}"}}"#)).is_err());
            assert!(serde_json::from_str::<PullRequest>(&format!(r#"{{"tag":"{bad_hex}","after":0,"limit":10}}"#)).is_err());
            assert!(serde_json::from_str::<WatchTag>(&format!(r#"{{"tag":"{bad_hex}","after":0}}"#)).is_err());
            assert!(serde_json::from_str::<WatchReady>(&format!(r#"{{"tag":"{bad_hex}","head":1}}"#)).is_err());
        }

        // Empty pull response round-trips.
        let empty = encode_pull_response(99, false, &[]).unwrap();
        assert_eq!(decode_pull_response(&empty).unwrap(), (99, false, vec![]));

        // Multi-item pull response round-trips.
        let a = vec![0x01; 4 << 10];
        let b = vec![0x02; 16 << 10];
        let encoded = encode_pull_response(12, true, &[(10, &a), (12, &b)]).unwrap();
        assert_eq!(decode_pull_response(&encoded).unwrap(), (12, true, vec![(10, a.clone()), (12, b.clone())]));

        // encode_pull_response validates bucket size, item count, and total byte limit.
        assert!(encode_pull_response(1, false, &[(1, &[0u8; 100])]).is_err(), "encode rejects non-bucket");
        let many: Vec<(u64, &[u8])> = (1..=(SF_PULL_MAX_LIMIT as u64 + 1)).map(|s| (s, a.as_slice())).collect();
        assert!(encode_pull_response(2000, false, &many).is_err(), "encode rejects > SF_PULL_MAX_LIMIT");
        let top = vec![0u8; (16 << 20) + (64 << 10)];
        assert!(encode_pull_response(2, false, &[(1, &top), (2, &top)]).is_err(), "encode rejects > SF_PULL_MAX_BYTES");

        // Malformed binary pull responses are rejected by decode_pull_response.
        let raw_pull = |next_seq: u64, has_more: u8, items: &[(u64, &[u8])]| {
            let mut buf = Vec::new();
            buf.extend_from_slice(&next_seq.to_be_bytes());
            buf.push(has_more);
            for &(seq, wire) in items {
                buf.extend_from_slice(&seq.to_be_bytes());
                buf.extend_from_slice(&(wire.len() as u32).to_be_bytes());
                buf.extend_from_slice(wire);
            }
            buf
        };
        assert!(decode_pull_response(&[0; 8]).is_err(), "truncated header");
        assert!(decode_pull_response(&raw_pull(99, 2, &[])).is_err(), "invalid has_more flag");
        assert!(decode_pull_response(&raw_pull(1, 0, &[(1, &[0u8; 100])])).is_err(), "invalid bucket length");
        assert!(decode_pull_response(&raw_pull(10, 0, &[(0, &a)])).is_err(), "seq == 0 rejected");
        assert!(decode_pull_response(&raw_pull(10, 0, &[(10, &a), (10, &a)])).is_err(), "non-monotonic seq");
        assert!(decode_pull_response(&raw_pull(9, 0, &[(10, &a)])).is_err(), "seq > next_seq");
        assert!(decode_pull_response(&raw_pull(0, 1, &[])).is_err(), "has_more with empty items and next_seq == 0");
        assert!(decode_pull_response(&raw_pull(5, 1, &[])).is_err(), "has_more with empty items");
        // Truncated item header (< 12 trailing bytes after the 9-byte header).
        let mut trunc_item_hdr = empty.clone();
        trunc_item_hdr.extend_from_slice(&[0u8; 11]);
        assert!(decode_pull_response(&trunc_item_hdr).is_err(), "truncated item header");
        // > SF_PULL_MAX_LIMIT items (1025 x 4 KiB = ~4.1 MiB, within SF_PULL_MAX_BYTES).
        let over_limit = raw_pull(2000, 0, &many);
        assert!(over_limit.len() <= SF_PULL_MAX_BYTES);
        assert!(decode_pull_response(&over_limit).is_err(), "1025 items exceeds SF_PULL_MAX_LIMIT");
        assert!(decode_pull_response(&encoded[..encoded.len() - 1]).is_err(), "truncated body");
        let oversized = vec![0u8; SF_PULL_MAX_BYTES + 1];
        assert!(decode_pull_response(&oversized).is_err(), "exceeds SF_PULL_MAX_BYTES");
    }

    #[test]
    fn inner_control_structs_round_trip() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let head = Head::sign(&sk, &[1; 32], 3, [2; 32], 1234);
        let moved = EpochMoved { epoch: 5, head };
        assert_eq!(serde_json::from_slice::<EpochMoved>(&serde_json::to_vec(&moved).unwrap()).unwrap(), moved);
    }
}
