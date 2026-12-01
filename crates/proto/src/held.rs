//! A held message: an MLS application message whose plaintext is its header's JSON, and whose authenticated data, clear
//! on the wire, is its [`Claim`]. Its author signs its sealing (`SEALING`), so that whose it is shows before it is
//! opened, and MLS authenticates its author as it opens. Every held message is publish-once in its send epoch; its id
//! is SHA-256 of its plaintext.

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{Bytes, leading};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    pub group: Bytes,
    /// The author's leaf signature key, and the epoch its membership began in: a key admitted again starts anew.
    pub author: Bytes,
    pub joined: u64,
    /// The membership's count of held messages in the group: 1, 2, 3, … across epochs (bounded by `i64::MAX`).
    pub seq: u64,
    /// 1-based counter of messages sent by `(author, joined)` in `epoch`.
    pub epoch_seq: u64,
    /// Send epoch of `seq - epoch_seq` (author's last message strictly before `epoch`), or `0` if `seq == epoch_seq`.
    pub prior_epoch: u64,
    /// The epoch its author sent it in (publish-once: must match the MLS epoch it opens in).
    pub epoch: u64,
    /// The id of the membership's message at `seq - 1`, and the epoch that one was sent in; none at seq 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev: Option<(Bytes, u64)>,
    /// The frontier of what the author's client had shown: at most one message per membership, none the author's.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deps: Vec<Ref>,
    /// The message it answers, which its prev or deps cover.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<Ref>,
    /// A JSON object with a `type`: the core's (`Control`), or a chat message.
    pub payload: Value,
}

/// A message by its author's membership and seq, its id, and the epoch it was sent in. Carried as
/// `[key, joined, seq, id, epoch]`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "Vec<Value>", into = "(Bytes, u64, u64, Bytes, u64)")]
pub struct Ref {
    pub key: Bytes,
    pub joined: u64,
    pub seq: u64,
    pub id: Bytes,
    pub epoch: u64,
}

impl TryFrom<Vec<Value>> for Ref {
    type Error = serde_json::Error;
    fn try_from(values: Vec<Value>) -> serde_json::Result<Self> {
        let (key, joined, seq, id, epoch) = leading(values, 5)?;
        Ok(Ref { key, joined, seq, id, epoch })
    }
}

impl From<Ref> for (Bytes, u64, u64, Bytes, u64) {
    fn from(r: Ref) -> Self {
        (r.key, r.joined, r.seq, r.id, r.epoch)
    }
}

/// Clear MLS authenticated data of a held message sealing: `[key, joined, seq, epoch_seq, id, epoch]`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "Vec<Value>", into = "(Bytes, u64, u64, u64, Bytes, u64)")]
pub struct Claim {
    pub key: Bytes,
    pub joined: u64,
    pub seq: u64,
    pub epoch_seq: u64,
    pub id: Bytes,
    pub epoch: u64,
}

impl TryFrom<Vec<Value>> for Claim {
    type Error = serde_json::Error;
    fn try_from(values: Vec<Value>) -> serde_json::Result<Self> {
        let (key, joined, seq, epoch_seq, id, epoch) = leading(values, 6)?;
        Ok(Claim { key, joined, seq, epoch_seq, id, epoch })
    }
}

impl From<Claim> for (Bytes, u64, u64, u64, Bytes, u64) {
    fn from(c: Claim) -> Self {
        (c.key, c.joined, c.seq, c.epoch_seq, c.id, c.epoch)
    }
}

/// A group member's active membership: its leaf signature key and the epoch its membership began in.
/// Carried as `[key, joined]`, ordered by `(key, joined)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "Vec<Value>", into = "(Bytes, u64)")]
pub struct Membership {
    pub key: Bytes,
    pub joined: u64,
}

impl TryFrom<Vec<Value>> for Membership {
    type Error = serde_json::Error;
    fn try_from(values: Vec<Value>) -> serde_json::Result<Self> {
        let (key, joined) = leading(values, 2)?;
        Ok(Membership { key, joined })
    }
}

impl From<Membership> for (Bytes, u64) {
    fn from(m: Membership) -> Self {
        (m.key, m.joined)
    }
}

/// What a sealing's signature covers, before `sealing`.
pub const SEALING: &[u8] = b"letmeknow sealing v2\0";

/// What its author signs of a sealing of `claim` in `group`, after `SEALING`:
/// `group || joined || seq || epoch_seq || epoch || id || digest` (where `digest` is SHA-256 of the MLS ciphertext).
pub fn sealing(group: &[u8], claim: &Claim, digest: &[u8]) -> Vec<u8> {
    [
        group,
        &claim.joined.to_be_bytes(),
        &claim.seq.to_be_bytes(),
        &claim.epoch_seq.to_be_bytes(),
        &claim.epoch.to_be_bytes(),
        &claim.id.0,
        digest,
    ]
    .concat()
}

impl Header {
    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("a header serializes")
    }

    /// The header of a plaintext, shaped as one must be.
    pub fn open(plaintext: &[u8]) -> Result<Self> {
        let header: Header = serde_json::from_slice(plaintext).context("a held message's header")?;
        ensure!(
            (1..=i64::MAX as u64).contains(&header.seq),
            "a held message seq out of range"
        );
        ensure!(
            header.epoch_seq >= 1 && header.epoch_seq <= header.seq,
            "a held message epoch_seq out of range"
        );
        ensure!(
            header.epoch >= header.joined,
            "a held message epoch precedes its membership"
        );
        ensure!(
            header.prev.is_some() == (header.seq > 1),
            "a held message out of its author's sequence"
        );
        if header.epoch_seq == 1 {
            let expected_prior = header.prev.as_ref().map_or(0, |(_, e)| *e);
            ensure!(
                header.prior_epoch == expected_prior,
                "a held message prior_epoch does not match prev"
            );
            if header.seq > 1 {
                ensure!(
                    header.joined <= header.prior_epoch && header.prior_epoch < header.epoch,
                    "a held message prior_epoch out of bounds"
                );
            }
        } else {
            let (_, prev_epoch) = header.prev.as_ref().expect("seq >= epoch_seq > 1 implies prev");
            ensure!(
                *prev_epoch == header.epoch,
                "an intra-epoch held message prev does not match epoch"
            );
            if header.seq == header.epoch_seq {
                ensure!(
                    header.prior_epoch == 0,
                    "a first-sending-epoch held message has nonzero prior_epoch"
                );
            } else {
                ensure!(
                    header.joined <= header.prior_epoch && header.prior_epoch < header.epoch,
                    "a held message prior_epoch out of bounds"
                );
            }
        }
        ensure!(header.payload["type"].is_string(), "a payload without a type");
        let mut memberships: Vec<(&Bytes, u64)> = header.deps.iter().map(|dep| (&dep.key, dep.joined)).collect();
        memberships.sort();
        memberships.dedup();
        ensure!(
            memberships.len() == header.deps.len()
                && !memberships.contains(&(&header.author, header.joined))
                && header.deps.iter().all(|dep| dep.seq >= 1),
            "a held message's deps name a membership twice, its author's, or nothing"
        );
        let covered = |r: &Ref| {
            (r.key == header.author && r.joined == header.joined && r.seq < header.seq)
                || header.deps.iter().any(|dep| dep.key == r.key && dep.joined == r.joined && dep.seq >= r.seq)
        };
        ensure!(header.reply_to.as_ref().is_none_or(covered), "a held message answers one its prev and deps do not cover");
        Ok(header)
    }
}

/// A held message's id: SHA-256 of its plaintext.
pub fn id(plaintext: &[u8]) -> [u8; 32] {
    Sha256::digest(plaintext).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn header() -> Header {
        Header {
            group: Bytes(vec![1; 16]),
            author: Bytes(vec![9; 32]),
            joined: 3,
            seq: 2,
            epoch_seq: 1,
            prior_epoch: 3,
            epoch: 4,
            prev: Some((Bytes(vec![4; 32]), 3)),
            deps: vec![Ref { key: Bytes(vec![5; 32]), joined: 0, seq: 7, id: Bytes(vec![6; 32]), epoch: 2 }],
            reply_to: None,
            payload: json!({ "type": "message", "content": "hi" }),
        }
    }

    #[test]
    fn headers_round_trip() {
        let plaintext = header().encode();
        assert_eq!(Header::open(&plaintext).unwrap(), header());
        let text = String::from_utf8(plaintext).unwrap();
        assert!(text.contains(r#""deps":[["BQ"#), "{text}");
    }

    #[test]
    fn tuples_ignore_what_later_releases_append() {
        let dep: Ref = serde_json::from_str(r#"["BQ",0,7,"Bg",2,{"later":1}]"#).unwrap();
        assert_eq!(dep, Ref { key: Bytes(vec![5]), joined: 0, seq: 7, id: Bytes(vec![6]), epoch: 2 });
        assert!(serde_json::from_str::<Ref>(r#"["BQ",0,7,"Bg"]"#).is_err(), "too few");

        let claim: Claim = serde_json::from_str(r#"["BQ",0,7,2,"Bg",4,{"later":1}]"#).unwrap();
        assert_eq!(claim, Claim { key: Bytes(vec![5]), joined: 0, seq: 7, epoch_seq: 2, id: Bytes(vec![6]), epoch: 4 });
        assert_eq!(serde_json::to_string(&claim).unwrap(), r#"["BQ",0,7,2,"Bg",4]"#);
        assert!(serde_json::from_str::<Claim>(r#"["BQ",0,7,2,"Bg"]"#).is_err(), "too few");

        let m: Membership = serde_json::from_str(r#"["BQ",3,{"later":1}]"#).unwrap();
        assert_eq!(m, Membership { key: Bytes(vec![5]), joined: 3 });
        assert_eq!(serde_json::to_string(&m).unwrap(), r#"["BQ",3]"#);
        assert!(serde_json::from_str::<Membership>(r#"["BQ"]"#).is_err(), "too few");
    }

    #[test]
    fn malformed_headers_are_refused() {
        let me = Ref { key: Bytes(vec![9; 32]), joined: 3, seq: 1, id: Bytes(vec![1; 32]), epoch: 3 };
        let cases = [
            // prev/seq mismatches and seq bounds
            Header { seq: 0, epoch_seq: 1, prior_epoch: 0, prev: None, ..header() },
            Header { seq: (i64::MAX as u64) + 1, ..header() },
            Header { prev: None, ..header() },
            Header { seq: 1, ..header() },
            // epoch_seq bounds
            Header { epoch_seq: 0, ..header() },
            Header { epoch_seq: 3, ..header() },
            // epoch < joined
            Header { epoch: 2, prior_epoch: 2, prev: Some((Bytes(vec![4; 32]), 2)), ..header() },
            // epoch_seq == 1: prior_epoch must equal prev.1 and joined <= prior_epoch < epoch
            Header { epoch_seq: 1, prior_epoch: 2, prev: Some((Bytes(vec![4; 32]), 3)), ..header() },
            Header { epoch_seq: 1, prior_epoch: 2, prev: Some((Bytes(vec![4; 32]), 2)), ..header() }, // prior_epoch < joined
            Header { epoch_seq: 1, prior_epoch: 4, prev: Some((Bytes(vec![4; 32]), 4)), ..header() }, // prior_epoch == epoch
            Header { seq: 1, epoch_seq: 1, prior_epoch: 3, prev: None, ..header() }, // seq == 1 requires prior_epoch == 0
            // epoch_seq > 1: prev.1 must equal epoch
            Header { seq: 2, epoch_seq: 2, prior_epoch: 0, prev: Some((Bytes(vec![4; 32]), 3)), ..header() },
            // epoch_seq > 1 && seq == epoch_seq: prior_epoch must be 0
            Header { seq: 2, epoch_seq: 2, prior_epoch: 3, prev: Some((Bytes(vec![4; 32]), 4)), ..header() },
            // epoch_seq > 1 && seq > epoch_seq: joined <= prior_epoch < epoch
            Header { seq: 3, epoch_seq: 2, prior_epoch: 0, prev: Some((Bytes(vec![4; 32]), 4)), ..header() },
            Header { seq: 3, epoch_seq: 2, prior_epoch: 2, prev: Some((Bytes(vec![4; 32]), 4)), ..header() },
            Header { seq: 3, epoch_seq: 2, prior_epoch: 4, prev: Some((Bytes(vec![4; 32]), 4)), ..header() },
            // payload and deps
            Header { payload: json!({ "content": "untyped" }), ..header() },
            Header { deps: vec![me.clone()], ..header() },
            Header { deps: vec![header().deps[0].clone(), header().deps[0].clone()], ..header() },
        ];
        for case in cases {
            assert!(Header::open(&case.encode()).is_err(), "{case:?}");
        }
        // Valid cases: seq=1 (epoch_seq=1, prior=0), first-sending-epoch intra-epoch (seq=2, epoch_seq=2, prior=0),
        // and later-epoch intra-epoch (seq=3, epoch_seq=2, prior=3).
        assert!(Header::open(&Header { seq: 1, epoch_seq: 1, prior_epoch: 0, prev: None, ..header() }.encode()).is_ok());
        assert!(Header::open(&Header { seq: 2, epoch_seq: 2, prior_epoch: 0, prev: Some((Bytes(vec![4; 32]), 4)), ..header() }.encode()).is_ok());
        assert!(Header::open(&Header { seq: 3, epoch_seq: 2, prior_epoch: 3, prev: Some((Bytes(vec![4; 32]), 4)), ..header() }.encode()).is_ok());
        let earlier = Ref { joined: 1, ..me };
        assert!(Header::open(&Header { deps: vec![earlier], ..header() }.encode()).is_ok(), "the author's earlier membership");
    }

    /// A reply answers a message its prev or deps cover: its author's earlier one, or one at or before a dep.
    #[test]
    fn a_reply_answers_what_its_prev_or_deps_cover() {
        let dep = header().deps[0].clone();
        let opens = |reply_to: Ref| Header::open(&Header { reply_to: Some(reply_to), ..header() }.encode()).is_ok();
        assert!(opens(Ref { key: Bytes(vec![9; 32]), joined: 3, seq: 1, id: Bytes(vec![4; 32]), epoch: 3 }), "its prev");
        assert!(opens(dep.clone()) && opens(Ref { seq: 6, ..dep.clone() }), "a dep, or before it");
        assert!(!opens(Ref { seq: 8, ..dep.clone() }), "past its dep");
        assert!(!opens(Ref { joined: 1, ..dep.clone() }), "another membership of the dep's key");
        assert!(!opens(Ref { key: Bytes(vec![9; 32]), joined: 3, seq: 2, ..dep }), "itself");
    }
}
