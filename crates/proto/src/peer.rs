//! Peer-signed payloads carried inside Store-and-Forward envelopes: summaries, intros, and admission exchanges.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Bytes, leading, membership::fixed32, ranges::Ranges};

/// What a summary's signature covers, before its body.
pub const SUMMARY: &[u8] = b"letmeknow summary v1\0";
/// What an intro's signature covers, before its body.
pub const INTRO: &[u8] = b"letmeknow intro v1\0";

/// A membership's seqs, carried as `[key, joined, seqs]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<Value>", into = "(Bytes, u64, Ranges)")]
pub struct Seqs {
    pub key: Bytes,
    pub joined: u64,
    pub seqs: Ranges,
}

impl TryFrom<Vec<Value>> for Seqs {
    type Error = serde_json::Error;
    fn try_from(values: Vec<Value>) -> serde_json::Result<Self> {
        let (key, joined, seqs) = leading(values, 3)?;
        Ok(Seqs { key, joined, seqs })
    }
}

impl From<Seqs> for (Bytes, u64, Ranges) {
    fn from(s: Seqs) -> Self {
        (s.key, s.joined, s.seqs)
    }
}

/// A member's state of a group, as it signs it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub group: Bytes,
    /// Its membership: its leaf signature key, and the epoch it joined in.
    pub member: Bytes,
    pub joined: u64,
    /// Grows with each summary the membership signs.
    pub version: u64,
    /// When it signed it, by its clock, in milliseconds.
    pub time: u64,
    pub epoch: u64,
    /// Per membership with any, the seqs it holds a sealing of, to serve.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub held: Vec<Seqs>,
    /// Per membership with any, the unkept seqs it holds sealed in `epoch` (kept on the wire for 0.27.7 committers;
    /// 0.27.8+ committers accept cumulative any-epoch receipts from `held`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sealed: Vec<Seqs>,
}

/// The longest intro, in bytes.
pub const MAX_INTRO: usize = 280;

/// What a member says of itself to a group, as it signs it: the highest version wins.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Intro {
    pub group: Bytes,
    /// Its membership: its leaf signature key, and the epoch it joined in.
    pub member: Bytes,
    pub joined: u64,
    pub version: u64,
    pub shown: Shown,
    /// None once the member cleared it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// The epoch a member was in as it signed its intro, and the capability of that epoch's log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shown {
    pub epoch: u64,
    #[serde(with = "fixed32")]
    pub capability: [u8; 32],
}

/// A signed summary or intro: `body` its JSON, `sig` its member's signature over `<DOMAIN> ‖ body`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signed {
    pub body: Bytes,
    pub sig: Bytes,
}

/// A joiner's request (`SF_KIND_JOIN_REQUEST`), encrypted to the invite's X25519 key on `join_req_tag`: the invite its
/// link names, by the group, the session key of the member that made it and the epoch that member's membership began in,
/// and its secret; the joiner's KeyPackage; and, if the joiner left the group by itself, its leave of that membership
/// (`Control::Leave`'s `sig`), by which the admitter removes it first if its key is a member still. The admitter answers
/// on `join_resp_tag` with `Answer<Admitted>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Join {
    pub group: Bytes,
    pub by: Bytes,
    pub joined: u64,
    pub secret: Bytes,
    pub key_package: Bytes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leave: Option<Bytes>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Admitted {
    /// The log entry that added the joiner.
    pub commit: Bytes,
    /// The Welcome to the joiner; the whole cut of the epoch the entry ended, where the joiner starts; and the
    /// committer's signature over the entry, the cut and the Welcome (`welcome_signed`).
    pub welcome: Bytes,
    pub cut: Vec<crate::held::Cut>,
    pub sig: Bytes,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shapes() {
        let seqs = Seqs { key: Bytes(vec![2]), joined: 3, seqs: Ranges::from(vec![(1, 10), (13, 50)]) };
        let text = serde_json::to_string(&seqs).unwrap();
        assert_eq!(text, r#"["Ag",3,[[1,10],[13,50]]]"#);
        assert_eq!(serde_json::from_str::<Seqs>(&text).unwrap(), seqs);
        let summary = r#"{"group":"AQ","member":"Ag","joined":0,"version":1,"time":2,"epoch":3}"#;
        let parsed: Summary = serde_json::from_str(summary).unwrap();
        assert_eq!(serde_json::to_string(&parsed).unwrap(), summary);
        let join = Join { group: Bytes(vec![4]), by: Bytes(vec![5]), joined: 6, secret: Bytes(vec![2]), key_package: Bytes(vec![3]), leave: None };
        let text = r#"{"group":"BA","by":"BQ","joined":6,"secret":"Ag","key_package":"Aw"}"#;
        assert_eq!(serde_json::to_string(&join).unwrap(), text);
        assert_eq!(serde_json::from_str::<Join>(text).unwrap(), join);
        let leaving = Join { leave: Some(Bytes(vec![7])), ..join };
        let text = serde_json::to_string(&leaving).unwrap();
        assert!(text.ends_with(r#","key_package":"Aw","leave":"Bw"}"#), "{text}");
        assert_eq!(serde_json::from_str::<Join>(&text).unwrap(), leaving);
    }
}
