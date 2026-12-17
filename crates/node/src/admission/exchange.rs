//! Keys for the two directions of admission. Only the link (or the persisted inviter record)
//! chooses a profile. Never try another suite on a parse error, failed authentication or timeout.

use anyhow::{Result, ensure};
use lmk_core::group::Invited;
use lmk_proto::{Bytes, hybrid, links::Invite, peer::Join, sf::{self, InviteChannelKeys, SfJoinResponse}};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::PendingJoin;
use crate::carrier::peer::InviteKeys;

/// The v2 fields retain their 0.29 representation. Hybrid rows deliberately omit those
/// required fields, so a 0.29 driver cannot resume them as a classical exchange.
#[derive(Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum Exchange {
    Hybrid { hybrid: HybridState },
    Legacy { joiner_eph_sk: [u8; 32], joiner_eph_pk: [u8; 32] },
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) enum HybridState {
    Waiting,
    Ready(Encapsulated),
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Encapsulated {
    ciphertext: Bytes,
    shared: [u8; 32],
}

impl Drop for Encapsulated {
    fn drop(&mut self) {
        self.shared.zeroize();
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        if let Self::Legacy { joiner_eph_sk, .. } = self {
            joiner_eph_sk.zeroize();
        }
    }
}

impl PendingJoin {
    pub(super) fn matches(&self, link: &Invite) -> bool {
        self.group == link.group && self.secret == link.secret && self.by == link.by
            && self.joined == link.joined && self.domain == link.domain && self.service_key == link.key
            && self.invite_pk == link.invite_pk && self.carrier_url == link.carrier_url()
            && matches!(self.exchange, Exchange::Hybrid { .. }) == link.hybrid
    }

    fn invite_hash(&self) -> [u8; 32] {
        Invited::new(Bytes(self.by.to_vec()), self.joined, &self.secret)
            .hash(&self.group).0.try_into().expect("SHA-256 invite hash")
    }

    pub(super) fn awaiting_key(&self) -> bool {
        matches!(self.exchange, Exchange::Hybrid { hybrid: HybridState::Waiting })
    }

    /// New attempts watch the publication first. Once pinned, only the response tag is needed,
    /// even if the carrier loses the original publication before the next request retry.
    pub(super) fn accept_key(&mut self, public: &[u8]) -> Result<()> {
        ensure!(self.awaiting_key() && hybrid::commitment(public) == self.invite_pk, "invalid invite key");
        let (ct, shared) = hybrid::encapsulate(public)?;
        let hash = self.invite_hash();
        self.join_resp_tag = hybrid::response_keys(&self.group, &hash, &self.invite_pk, &hybrid::id(&ct)).tag;
        self.exchange = Exchange::Hybrid { hybrid: HybridState::Ready(Encapsulated { ciphertext: Bytes(ct), shared: *shared }) };
        Ok(())
    }

    pub(super) fn request(&self, payload: &[u8]) -> Result<(InviteChannelKeys, Vec<u8>)> {
        let hash = self.invite_hash();
        match &self.exchange {
            Exchange::Legacy { joiner_eph_sk, .. } => {
                let ch = sf::join_req_keys(&self.group, &hash);
                let wire = sf::seal_v2_with_key_random_nonce(
                    &ch.tag, &self.invite_pk, joiner_eph_sk, sf::SF_KIND_JOIN_REQUEST, payload,
                )?;
                Ok((ch, wire))
            }
            Exchange::Hybrid { hybrid: HybridState::Ready(k) } => {
                let ch = hybrid::request_keys(&self.group, &hash, &self.invite_pk);
                let wire = hybrid::seal_request(&ch.tag, &self.invite_pk, &k.ciphertext.0, &k.shared, payload)?;
                Ok((ch, wire))
            }
            Exchange::Hybrid { hybrid: HybridState::Waiting } => anyhow::bail!("still awaiting the pinned invite key"),
        }
    }

    pub(crate) fn receiver(&self) -> Receiver {
        match &self.exchange {
            Exchange::Legacy { joiner_eph_sk, .. } => Receiver::Legacy {
                sk: Zeroizing::new(*joiner_eph_sk), inviter: self.invite_pk,
            },
            Exchange::Hybrid { hybrid: HybridState::Waiting } => Receiver::Publication { pin: self.invite_pk },
            Exchange::Hybrid { hybrid: HybridState::Ready(k) } => Receiver::Hybrid {
                pin: self.invite_pk, attempt: hybrid::id(&k.ciphertext.0), shared: Zeroizing::new(k.shared),
            },
        }
    }
}

#[derive(Clone)]
pub(crate) enum Receiver {
    Publication { pin: [u8; 32] },
    Hybrid { pin: [u8; 32], attempt: [u8; 32], shared: Zeroizing<[u8; 32]> },
    Legacy { sk: Zeroizing<[u8; 32]>, inviter: [u8; 32] },
}

pub(crate) enum Received {
    PublicKey(Vec<u8>),
    Answer(Box<SfJoinResponse>),
}

impl Receiver {
    /// Authenticate the inviter for both refusals and successes. A response must come from
    /// the holder of the pinned key (or the joiner itself), not just another link holder.
    pub(crate) fn open(&self, tag: &[u8; 32], wire: &[u8], limit: usize) -> Result<Received> {
        let payload = match self {
            Self::Publication { pin } => return Ok(Received::PublicKey(hybrid::open_key(pin, wire)?)),
            Self::Hybrid { pin, attempt, shared } => hybrid::open_response(tag, pin, attempt, shared, wire)?,
            Self::Legacy { sk, inviter } => {
                ensure!(wire.get(1..33) == Some(inviter.as_slice()), "unexpected invitation sender");
                let (kind, data, sender) = sf::open_v2(tag, sk, wire)?;
                ensure!(kind == sf::SF_KIND_JOIN_RESPONSE && sender == *inviter, "invalid invitation response");
                data
            }
        };
        ensure!(payload.len() <= limit, "oversized invitation response");
        Ok(Received::Answer(serde_json::from_slice(&payload)?))
    }
}

/// Only the per-attempt secret, not the inviter's hybrid decapsulation key, goes to the handler.
enum ReplyKey {
    Hybrid { shared: Zeroizing<[u8; 32]>, pin: [u8; 32] },
    Legacy(Zeroizing<[u8; 32]>),
}

pub(super) struct Reply {
    pub(super) attempt: [u8; 32],
    pub(super) channel: InviteChannelKeys,
    key: ReplyKey,
}

impl Reply {
    pub(super) fn seal(&self, inner: &[u8]) -> Result<Vec<u8>> {
        let tag = &self.channel.tag;
        match &self.key {
            ReplyKey::Hybrid { shared, pin } => hybrid::seal_response(tag, pin, &self.attempt, shared, inner),
            ReplyKey::Legacy(sk) => sf::seal_v2_with_key_random_nonce(tag, &self.attempt, sk, sf::SF_KIND_JOIN_RESPONSE, inner),
        }
    }
}

pub(crate) struct InboundJoinRequest {
    pub(super) reply: Reply,
    pub(super) join: Join,
}

impl InviteKeys {
    pub(crate) fn request_tag(&self, gid: &[u8; 16], hash: &[u8; 32]) -> [u8; 32] {
        match self {
            Self::Hybrid { pin, .. } => hybrid::request_keys(gid, hash, pin).tag,
            Self::Legacy { .. } => sf::join_req_keys(gid, hash).tag,
        }
    }

    pub(crate) fn open_request(
        &self, gid: &[u8], hash: &[u8; 32], tag: &[u8; 32], wire: &[u8], limit: usize,
    ) -> Result<InboundJoinRequest> {
        let gid = gid.try_into()?;
        let (payload, reply) = match self {
            Self::Hybrid { seed, pin } => {
                let (data, attempt, shared) = hybrid::open_request(tag, seed, pin, wire)?;
                let channel = hybrid::response_keys(gid, hash, pin, &attempt);
                (data, Reply { attempt, channel, key: ReplyKey::Hybrid { shared, pin: *pin } })
            }
            Self::Legacy { sk, .. } => {
                let (kind, data, attempt) = sf::open_v2(tag, sk, wire)?;
                ensure!(kind == sf::SF_KIND_JOIN_REQUEST, "invalid invitation request");
                let channel = sf::join_resp_keys(gid, hash, &attempt);
                (data, Reply { attempt, channel, key: ReplyKey::Legacy(Zeroizing::new(*sk)) })
            }
        };
        ensure!(payload.len() <= limit, "oversized invitation request");
        Ok(InboundJoinRequest { reply, join: serde_json::from_slice(&payload)? })
    }
}
