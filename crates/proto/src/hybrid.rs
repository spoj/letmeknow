//! V3 invite envelopes using RustCrypto X-Wing (draft 06). The wire is one of:
//! - `03 || public key || zero padding` (exactly 4 KiB, on the key publication channel)
//! - `03 || X-Wing ciphertext || nonce || AEAD ciphertext` (request)
//! - `03 || nonce || AEAD ciphertext` (response)
//!
//! The joiner encapsulates once and retains the ciphertext and shared secret for retries.
//! Both sides can authenticate responses from that secret; the joiner accepts a response
//! on its own attempt, not a transferable proof of the inviter's identity.

use anyhow::{Context, Result, anyhow, ensure};
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x_wing::{
    CIPHERTEXT_SIZE, Ciphertext, DecapsulationKeyRejectNonContrib, ENCAPSULATION_KEY_SIZE, EncapsulationKey,
    kem::{Decapsulator, Encapsulate, KeyExport, TryDecapsulate},
};
use zeroize::Zeroizing;

use crate::{
    random::random,
    sf::{self, InviteChannelKeys, SF_KIND_JOIN_REQUEST, SF_KIND_JOIN_RESPONSE, SF_VERSION_V3},
};

const KEY_BUCKET: usize = sf::SF_BUCKETS[0];
const KEY_END: usize = 1 + ENCAPSULATION_KEY_SIZE;
const REQUEST_CT_END: usize = 1 + CIPHERTEXT_SIZE;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const FRAME_LEN: usize = 5; // Inner kind and big-endian u32 payload length.

const COMMIT_DOMAIN: &[u8] = b"letmeknow hybrid invite public key v3\0";
const ATTEMPT_DOMAIN: &[u8] = b"letmeknow hybrid invite attempt v3\0";
const KEY_CHANNEL: &[u8] = b"letmeknow hybrid invite key channel v3\0";
const REQUEST_CHANNEL: &[u8] = b"letmeknow hybrid invite request channel v3\0";
const RESPONSE_CHANNEL: &[u8] = b"letmeknow hybrid invite response channel v3\0";
const AEAD_SALT: &[u8] = b"letmeknow hybrid invite aead salt v3\0";
const REQUEST_AEAD: &[u8] = b"letmeknow hybrid invite request aead v3\0";
const RESPONSE_AEAD: &[u8] = b"letmeknow hybrid invite response aead v3\0";
const AAD_DOMAIN: &[u8] = b"letmeknow hybrid invite envelope v3\0";

type SharedSecret = Zeroizing<[u8; 32]>;

/// The X-Wing encapsulation key corresponding to a private invitation seed.
pub fn public_key(seed: &[u8; 32]) -> Vec<u8> {
    DecapsulationKeyRejectNonContrib::new(seed.into()).encapsulation_key().to_bytes().to_vec()
}

/// The public-key commitment pinned in the invitation link.
pub fn commitment(public: &[u8]) -> [u8; 32] {
    digest(COMMIT_DOMAIN, public)
}

/// The canonical public-key publication. No private invitation data is included.
pub fn key_wire(seed: &[u8; 32]) -> Vec<u8> {
    let mut wire = vec![0; KEY_BUCKET];
    wire[0] = SF_VERSION_V3;
    wire[1..KEY_END].copy_from_slice(&public_key(seed));
    wire
}

/// Checks the publication framing, pin, and encapsulation key before any request is sent.
pub fn open_key(pin: &[u8; 32], wire: &[u8]) -> Result<Vec<u8>> {
    ensure!(wire.len() == KEY_BUCKET, "invalid hybrid key publication size");
    ensure!(wire[0] == SF_VERSION_V3, "unsupported hybrid key publication version");
    ensure!(wire[KEY_END..].iter().all(|&b| b == 0), "nonzero hybrid key publication padding");
    let public = &wire[1..KEY_END];
    ensure!(commitment(public) == *pin, "hybrid invite key does not match pin");
    parse_public(public)?;
    Ok(public.to_vec())
}

fn parse_public(public: &[u8]) -> Result<EncapsulationKey> {
    let key = EncapsulationKey::try_from(public).map_err(|_| anyhow!("invalid X-Wing public key"))?;
    // X-Wing 0.1.1 has no checked encapsulator. The last 32 bytes are the X25519
    // public key; the S&F check detects all inputs giving all-zero DH for clamped scalars.
    let x25519 = public[ENCAPSULATION_KEY_SIZE - 32..].try_into()?;
    ensure!(sf::is_valid_x25519_public(x25519), "non-contributory X-Wing public key");
    Ok(key)
}

/// One fresh encapsulation for a new attempt. Reuse the returned pair, not the wire nonce, on retries.
pub fn encapsulate(public: &[u8]) -> Result<(Vec<u8>, SharedSecret)> {
    let (ct, shared) = parse_public(public)?.encapsulate();
    let shared = Zeroizing::new(shared);
    Ok((ct.to_vec(), Zeroizing::new(shared.0)))
}

/// An attempt's public ID, stable across resealings of the same X-Wing ciphertext.
pub fn id(ct: &[u8]) -> [u8; 32] {
    digest(ATTEMPT_DOMAIN, ct)
}

fn digest(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    Sha256::new().chain_update(domain).chain_update(bytes).finalize().into()
}

/// Write keys for the pinned public-key publication channel.
pub fn key_keys(gid: &[u8; 16], hash: &[u8; 32], pin: &[u8; 32]) -> InviteChannelKeys {
    sf::derive_channel_keys(KEY_CHANNEL, &[&gid[..], hash, pin].concat())
}

/// Write keys for the hybrid request channel.
pub fn request_keys(gid: &[u8; 16], hash: &[u8; 32], pin: &[u8; 32]) -> InviteChannelKeys {
    sf::derive_channel_keys(REQUEST_CHANNEL, &[&gid[..], hash, pin].concat())
}

/// Write keys for the attempt-specific hybrid response channel.
pub fn response_keys(gid: &[u8; 16], hash: &[u8; 32], pin: &[u8; 32], attempt: &[u8; 32]) -> InviteChannelKeys {
    sf::derive_channel_keys(RESPONSE_CHANNEL, &[&gid[..], hash, pin, attempt].concat())
}

#[derive(Clone, Copy)]
#[repr(u8)]
enum Direction {
    Request = SF_KIND_JOIN_REQUEST,
    Response = SF_KIND_JOIN_RESPONSE,
}

impl Direction {
    fn nonce_offset(self) -> usize {
        match self {
            Self::Request => REQUEST_CT_END,
            Self::Response => 1,
        }
    }

    fn header_len(self) -> usize {
        self.nonce_offset() + NONCE_LEN
    }

    fn inner_limit(self) -> usize {
        match self {
            Self::Request => 64 << 10,
            Self::Response => 8 << 20,
        }
    }

    fn bucket(self, inner_len: usize) -> Option<usize> {
        if inner_len > self.inner_limit() {
            return None;
        }
        sf::bucket_with_overhead(inner_len, self.header_len() + TAG_LEN + FRAME_LEN)
    }

    fn check_wire(self, wire: &[u8]) -> Result<()> {
        let max = self.bucket(self.inner_limit()).expect("invite limit fits S&F buckets");
        ensure!(wire.len() <= max && sf::is_valid_bucket(wire.len()), "invalid hybrid envelope bucket");
        ensure!(wire[0] == SF_VERSION_V3, "unsupported hybrid envelope version");
        Ok(())
    }

    fn cipher(self, tag: &[u8; 32], pin: &[u8; 32], attempt: &[u8; 32], shared: &[u8; 32]) -> XChaCha20Poly1305 {
        let label = match self {
            Self::Request => REQUEST_AEAD,
            Self::Response => RESPONSE_AEAD,
        };
        let hk = Hkdf::<Sha256>::new(Some(AEAD_SALT), shared);
        let mut key = Zeroizing::new([0; 32]);
        hk.expand_multi_info(&[label, pin, attempt, tag], &mut *key).expect("32-byte HKDF expand");
        XChaCha20Poly1305::new((&*key).into())
    }

    fn aad(self, tag: &[u8; 32], attempt: &[u8; 32], bucket: usize) -> Vec<u8> {
        [AAD_DOMAIN, &[SF_VERSION_V3, self as u8], tag, attempt, &(bucket as u32).to_be_bytes()].concat()
    }

    fn seal(
        self,
        tag: &[u8; 32],
        pin: &[u8; 32],
        attempt: &[u8; 32],
        shared: &[u8; 32],
        kem_ct: &[u8],
        inner: &[u8],
    ) -> Result<Vec<u8>> {
        let bucket = self.bucket(inner.len()).context("payload exceeds hybrid invite envelope limit")?;
        let plaintext = sf::pack_envelope_plaintext(bucket - self.header_len() - TAG_LEN, self as u8, inner);
        let nonce = random::<NONCE_LEN>();
        let aad = self.aad(tag, attempt, bucket);
        let ciphertext = self
            .cipher(tag, pin, attempt, shared)
            .encrypt((&nonce).into(), Payload { msg: &plaintext, aad: &aad })
            .map_err(|_| anyhow!("hybrid envelope encryption failed"))?;
        let mut wire = Vec::with_capacity(bucket);
        wire.push(SF_VERSION_V3);
        wire.extend_from_slice(kem_ct);
        wire.extend_from_slice(&nonce);
        wire.extend_from_slice(&ciphertext);
        debug_assert_eq!(wire.len(), bucket);
        Ok(wire)
    }

    /// The caller checks version and bucket before decapsulation or decryption.
    fn open(
        self,
        tag: &[u8; 32],
        pin: &[u8; 32],
        attempt: &[u8; 32],
        shared: &[u8; 32],
        wire: &[u8],
    ) -> Result<Vec<u8>> {
        let nonce: &[u8; NONCE_LEN] = wire[self.nonce_offset()..self.header_len()].try_into()?;
        let aad = self.aad(tag, attempt, wire.len());
        let plaintext = Zeroizing::new(
            self.cipher(tag, pin, attempt, shared)
                .decrypt(nonce.into(), Payload { msg: &wire[self.header_len()..], aad: &aad })
                .map_err(|_| anyhow!("invalid hybrid envelope authentication"))?,
        );
        let (kind, inner) = sf::unpack_envelope_plaintext(&plaintext, wire.len(), |len| self.bucket(len), "v3")?;
        ensure!(kind == self as u8, "invalid hybrid envelope kind");
        Ok(inner)
    }
}

/// Seals a request using a saved encapsulation, with a fresh nonce for each upload.
pub fn seal_request(tag: &[u8; 32], pin: &[u8; 32], ct: &[u8], shared: &[u8; 32], inner: &[u8]) -> Result<Vec<u8>> {
    ensure!(ct.len() == CIPHERTEXT_SIZE, "invalid X-Wing ciphertext size");
    Direction::Request.seal(tag, pin, &id(ct), shared, ct, inner)
}

/// Opens a request, returning the inner bytes, attempt ID, and secret for sealing its response.
pub fn open_request(
    tag: &[u8; 32],
    seed: &[u8; 32],
    pin: &[u8; 32],
    wire: &[u8],
) -> Result<(Vec<u8>, [u8; 32], SharedSecret)> {
    Direction::Request.check_wire(wire)?;
    let ct = <&Ciphertext>::try_from(&wire[1..REQUEST_CT_END])?;
    let key = DecapsulationKeyRejectNonContrib::new(seed.into());
    ensure!(commitment(&key.encapsulation_key().to_bytes()) == *pin, "hybrid invite seed does not match pin");
    let shared = Zeroizing::new(key.try_decapsulate(ct).map_err(|_| anyhow!("non-contributory X-Wing ciphertext"))?);
    let shared = Zeroizing::new(shared.0);
    let attempt = id(ct);
    let inner = Direction::Request.open(tag, pin, &attempt, &shared, wire)?;
    Ok((inner, attempt, shared))
}

/// Seals either a refusal or an admission under the request's shared secret.
pub fn seal_response(
    tag: &[u8; 32],
    pin: &[u8; 32],
    attempt: &[u8; 32],
    shared: &[u8; 32],
    inner: &[u8],
) -> Result<Vec<u8>> {
    Direction::Response.seal(tag, pin, attempt, shared, &[], inner)
}

/// Opens a response for the exact saved attempt.
pub fn open_response(
    tag: &[u8; 32],
    pin: &[u8; 32],
    attempt: &[u8; 32],
    shared: &[u8; 32],
    wire: &[u8],
) -> Result<Vec<u8>> {
    Direction::Response.check_wire(wire)?;
    Direction::Response.open(tag, pin, attempt, shared, wire)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Answer, peer::Admitted};

    const SEED: [u8; 32] = [1; 32];
    const TAG: [u8; 32] = [2; 32];

    #[test]
    fn publication_checks_pin_version_size_and_padding() {
        let public = public_key(&SEED);
        let pin = commitment(&public);
        let mut wire = key_wire(&SEED);
        assert_eq!(wire, key_wire(&SEED));
        assert_eq!(wire.len(), 4 << 10);
        assert_eq!(open_key(&pin, &wire).unwrap(), public);
        assert!(open_key(&[0; 32], &wire).is_err());
        assert!(open_key(&pin, &wire[..wire.len() - 1]).is_err());
        wire[KEY_END] = 1;
        assert!(open_key(&pin, &wire).is_err());
        wire[KEY_END] = 0;
        wire[0] = sf::SF_VERSION_V2;
        assert!(open_key(&pin, &wire).is_err());

        // An ML-KEM coefficient >= q is invalid even with a matching pin.
        wire[0] = SF_VERSION_V3;
        wire[1..3].fill(0xff);
        let bad_public = &wire[1..KEY_END];
        assert!(open_key(&commitment(bad_public), &wire).is_err());
        assert!(encapsulate(bad_public).is_err());
        assert!(encapsulate(&public[..public.len() - 1]).is_err());
        assert!(encapsulate(&[0; ENCAPSULATION_KEY_SIZE + 1]).is_err());
    }

    #[test]
    fn channels_bind_invite_and_attempt() {
        let (gid, hash, pin, attempt) = ([1; 16], [2; 32], [3; 32], [4; 32]);
        let key = key_keys(&gid, &hash, &pin);
        let req = request_keys(&gid, &hash, &pin);
        let resp = response_keys(&gid, &hash, &pin, &attempt);
        assert_ne!(key.tag, req.tag);
        assert_ne!(key.tag, resp.tag);
        assert_ne!(req.tag, resp.tag);
        assert_ne!(req.tag, sf::join_req_keys(&gid, &hash).tag);
        assert_ne!(resp.tag, sf::join_resp_keys(&gid, &hash, &attempt).tag);
        assert_ne!(key.tag, key_keys(&gid, &hash, &[0; 32]).tag);
        assert_ne!(req.tag, request_keys(&[0; 16], &hash, &pin).tag);
        assert_ne!(req.tag, request_keys(&gid, &[0; 32], &pin).tag);
        assert_ne!(resp.tag, response_keys(&gid, &hash, &pin, &[0; 32]).tag);
    }

    #[test]
    fn retry_one_encapsulation_for_admitted_and_refused() {
        let wire = key_wire(&SEED);
        let pin = commitment(&public_key(&SEED));
        let public = open_key(&pin, &wire).unwrap();
        let (ct, joiner_secret) = encapsulate(&public).unwrap();
        let (other_ct, _) = encapsulate(&public).unwrap();
        assert_ne!(id(&ct), id(&other_ct));

        let gid = [3; 16];
        let hash = [4; 32];
        let req_tag = request_keys(&gid, &hash, &pin).tag;
        let request = || seal_request(&req_tag, &pin, &ct, &joiner_secret, b"join").unwrap();
        let (request1, request2) = (request(), request());
        assert_eq!(&request1[1..REQUEST_CT_END], ct);
        assert_eq!(&request2[1..REQUEST_CT_END], ct);
        let nonce = REQUEST_CT_END..Direction::Request.header_len();
        assert_ne!(request1[nonce.clone()], request2[nonce]);
        let (inner, attempt, inviter_secret) = open_request(&req_tag, &SEED, &pin, &request1).unwrap();
        let (inner2, attempt2, inviter_secret2) = open_request(&req_tag, &SEED, &pin, &request2).unwrap();
        assert_eq!(inner, b"join");
        assert_eq!(inner, inner2);
        assert_eq!(attempt, id(&ct));
        assert_eq!(attempt, attempt2);
        assert!(*inviter_secret == *joiner_secret && *inviter_secret2 == *joiner_secret);

        let resp_tag = response_keys(&gid, &hash, &pin, &attempt).tag;
        for answer in [
            Answer::Refused { refused: "refused".into() },
            Answer::Ok(Admitted {
                commit: [5; 32].into(),
                welcome: [6; 32].into(),
                memberships: vec![],
                added: vec![],
                carrier: "https://carrier.example".into(),
                sig: [7; 64].into(),
            }),
        ] {
            let inner = serde_json::to_vec(&answer).unwrap();
            let response = || seal_response(&resp_tag, &pin, &attempt, &inviter_secret, &inner).unwrap();
            let (response1, response2) = (response(), response());
            assert_ne!(response1[1..1 + NONCE_LEN], response2[1..1 + NONCE_LEN]);
            for wire in [response1, response2] {
                let opened = open_response(&resp_tag, &pin, &attempt, &joiner_secret, &wire).unwrap();
                assert_eq!(serde_json::from_slice::<Answer<Admitted>>(&opened).unwrap(), answer);
            }
        }
    }

    #[test]
    fn envelopes_reject_wrong_context_reflection_and_tampering() {
        let public = public_key(&SEED);
        let pin = commitment(&public);
        let (ct, shared) = encapsulate(&public).unwrap();
        let attempt = id(&ct);
        let request = seal_request(&TAG, &pin, &ct, &shared, b"same payload").unwrap();
        let response = seal_response(&TAG, &pin, &attempt, &shared, b"same payload").unwrap();
        assert!(open_request(&TAG, &SEED, &pin, &response).is_err());
        assert!(open_response(&TAG, &pin, &attempt, &shared, &request).is_err());
        assert!(open_request(&TAG, &[0; 32], &pin, &request).is_err());
        assert!(open_request(&[0; 32], &SEED, &pin, &request).is_err());
        assert!(open_request(&TAG, &SEED, &[0; 32], &request).is_err());
        let wrong_pin_request = seal_request(&TAG, &[0; 32], &ct, &shared, b"same payload").unwrap();
        assert!(open_request(&TAG, &SEED, &[0; 32], &wrong_pin_request).is_err());
        assert!(open_response(&[0; 32], &pin, &attempt, &shared, &response).is_err());
        assert!(open_response(&TAG, &[0; 32], &attempt, &shared, &response).is_err());
        assert!(open_response(&TAG, &pin, &[0; 32], &shared, &response).is_err());
        assert!(open_response(&TAG, &pin, &attempt, &[0; 32], &response).is_err());
        assert!(seal_request(&TAG, &pin, &ct[1..], &shared, b"x").is_err());
        for index in [0, 1, REQUEST_CT_END, Direction::Request.header_len(), request.len() - 1] {
            let mut bad = request.clone();
            bad[index] ^= 1;
            assert!(open_request(&TAG, &SEED, &pin, &bad).is_err(), "tampered byte {index}");
        }
        for index in [0, 1, Direction::Response.header_len(), response.len() - 1] {
            let mut bad = response.clone();
            bad[index] ^= 1;
            assert!(open_response(&TAG, &pin, &attempt, &shared, &bad).is_err(), "tampered byte {index}");
        }
        let mut resized = response;
        resized.resize(16 << 10, 0);
        assert!(open_response(&TAG, &pin, &attempt, &shared, &resized).is_err());
    }

    #[test]
    fn checked_x25519_in_both_kem_roles() {
        let public = public_key(&SEED);
        let pin = commitment(&public);
        let (ct, shared) = encapsulate(&public).unwrap();
        let mut point_one = [0; 32];
        point_one[0] = 1;
        let order_eight = hex::decode("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800").unwrap();
        for bad in [[0; 32], point_one, order_eight.try_into().unwrap()] {
            let mut bad_pub = public.clone();
            bad_pub[ENCAPSULATION_KEY_SIZE - 32..].copy_from_slice(&bad);
            assert!(encapsulate(&bad_pub).unwrap_err().to_string().contains("non-contributory"));
            let mut bad_ct = ct.clone();
            bad_ct[CIPHERTEXT_SIZE - 32..].copy_from_slice(&bad);
            let request = seal_request(&TAG, &pin, &bad_ct, &shared, b"x").unwrap();
            assert!(open_request(&TAG, &SEED, &pin, &request).unwrap_err().to_string().contains("non-contributory"));
        }
    }

    #[test]
    fn canonical_plaintext_and_bucket_limits() {
        let dir = Direction::Response;
        let (pin, attempt, shared) = ([0; 32], [1; 32], [3; 32]);
        let forge = |bucket, kind, pad_byte| {
            let mut pt = sf::pack_envelope_plaintext(bucket - dir.header_len() - TAG_LEN, kind, b"x");
            pt[6] = pad_byte;
            let nonce = [0; NONCE_LEN];
            let aad = dir.aad(&TAG, &attempt, bucket);
            let ct = dir
                .cipher(&TAG, &pin, &attempt, &shared)
                .encrypt((&nonce).into(), Payload { msg: &pt, aad: &aad })
                .unwrap();
            [&[SF_VERSION_V3][..], &nonce, &ct].concat()
        };
        for wire in [
            forge(16 << 10, SF_KIND_JOIN_RESPONSE, 0),
            forge(4 << 10, SF_KIND_JOIN_RESPONSE, 1),
            forge(4 << 10, SF_KIND_JOIN_REQUEST, 0),
        ] {
            assert!(open_response(&TAG, &pin, &attempt, &shared, &wire).is_err());
        }
        for dir in [Direction::Request, Direction::Response] {
            let floor_max = KEY_BUCKET - (dir.header_len() + TAG_LEN + FRAME_LEN);
            assert_eq!(dir.bucket(floor_max), Some(4 << 10));
            assert_eq!(dir.bucket(floor_max + 1), Some(16 << 10));
            assert!(dir.bucket(dir.inner_limit()).is_some());
            assert_eq!(dir.bucket(dir.inner_limit() + 1), None);
        }
    }
}
