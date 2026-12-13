//! Peer-signed payloads carried inside Store-and-Forward envelopes: intros and admission exchanges.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Bytes, held::Membership, leading, membership::fixed32, ranges::Ranges};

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

/// The longest intro, in bytes.
pub const MAX_INTRO: usize = 280;
/// Maximum advertised terminal addresses in one signed intro.
pub const MAX_ROUTES: usize = 32;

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
    /// Room-specific terminal return addresses, covered by the member signature.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub routes: Routes,
}

pub type Routes = std::collections::BTreeMap<String, String>;

pub fn route_id(id: &str) -> bool {
    id.len() == 16 && id.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

impl Intro {
    pub fn valid_routes(&self) -> bool {
        self.routes.len() <= MAX_ROUTES && self.routes.iter().all(|(id, text)| route_id(id) && text.len() <= MAX_INTRO)
    }
}

/// The epoch a member was in as it signed its intro, and the capability of that epoch's log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shown {
    pub epoch: u64,
    #[serde(with = "fixed32")]
    pub capability: [u8; 32],
}

/// A signed peer payload (e.g. an [`Intro`]): `body` its JSON, `sig` its member's signature over `<DOMAIN> ‖ body`.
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
    /// The Welcome to the joiner; the memberships of the epoch the entry ended; the sorted unique 32-byte session keys
    /// added by this commit; the resolved single carrier URL for the new epoch; and the committer's signature over
    /// `(commit, memberships, added, carrier, welcome)` (`welcome_signed`).
    pub welcome: Bytes,
    pub memberships: Vec<Membership>,
    pub added: Vec<Bytes>,
    pub carrier: String,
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
        let join = Join { group: Bytes(vec![4]), by: Bytes(vec![5]), joined: 6, secret: Bytes(vec![2]), key_package: Bytes(vec![3]), leave: None };
        let text = r#"{"group":"BA","by":"BQ","joined":6,"secret":"Ag","key_package":"Aw"}"#;
        assert_eq!(serde_json::to_string(&join).unwrap(), text);
        assert_eq!(serde_json::from_str::<Join>(text).unwrap(), join);
        let leaving = Join { leave: Some(Bytes(vec![7])), ..join };
        let text = serde_json::to_string(&leaving).unwrap();
        assert!(text.ends_with(r#","key_package":"Aw","leave":"Bw"}"#), "{text}");
        assert_eq!(serde_json::from_str::<Join>(&text).unwrap(), leaving);

        let admitted = Admitted {
            commit: Bytes(vec![1]),
            welcome: Bytes(vec![2]),
            memberships: vec![Membership { key: Bytes(vec![3]), joined: 0 }],
            added: vec![Bytes(vec![5])],
            carrier: "https://sf.example".into(),
            sig: Bytes(vec![4]),
        };
        let encoded = serde_json::to_string(&admitted).unwrap();
        assert_eq!(serde_json::from_str::<Admitted>(&encoded).unwrap(), admitted);
    }
}
