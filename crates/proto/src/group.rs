//! What a group's MLS state carries for us, and the plaintext of its application messages.

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{Bytes, directory};

pub const PROTOCOL: u32 = 18;
/// Minimum and maximum values for `Settings.carry` (days, bounded by the 7-day carrier TTL).
pub const MIN_CARRY: u32 = 1;
pub const MAX_CARRY: u32 = 7;
/// What a member's leave covers, before the group's id and the epoch its membership began in.
pub const LEAVE: &[u8] = b"letmeknow leave v1\0";
/// The private-use extension types: settings in the group context, and leaf data.
pub const SETTINGS_EXTENSION: u16 = 0xff01;
pub const LEAF_EXTENSION: u16 = 0xff02;

/// T's default: daily.
pub const UPDATE: u32 = 24 * 60 * 60;

/// Where a log lives: the membership service whose key is `key`, which its domain's directory names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Service {
    Serve {
        key: Bytes,
        #[serde(deserialize_with = "directory::deserialize_domain")]
        domain: String,
        #[serde(flatten)]
        rest: Map<String, Value>,
    },
    /// A kind of service a newer letmeknow made, kept as it is.
    #[serde(untagged)]
    Newer(Value),
}

/// Where a group's Store-and-Forward envelopes travel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Carrier {
    /// Follow Plane 1 `/.well-known/letmeknow.json` `carriers` (defaulting to `https://<membership.domain>`).
    Directory,
    /// Explicitly pinned single carrier base URL (canonical `https://<domain>`, validated with `check_carrier_url`).
    Mailbox {
        url: String,
        #[serde(flatten)]
        rest: Map<String, Value>,
    },
    /// A kind of carrier a newer letmeknow made, kept as it is.
    #[serde(untagged)]
    Newer(Value),
}

/// The group context extension `SETTINGS_EXTENSION`. Only its admins change it, and only its lists (of keys each in its
/// one form, `is_key`) and its `carrier`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub protocol: u32,
    /// H: how many days members carry the group's messages for others (`MIN_CARRY..=MAX_CARRY`).
    pub carry: u32,
    /// T: how many seconds a member's leaf goes between updates.
    pub update: u32,
    pub membership: Service,
    /// Where this group's Store-and-Forward envelopes travel.
    pub carrier: Carrier,
    /// Exact MLS signing keys of administrators.
    pub admins: Vec<Bytes>,
    /// Additional exact device keys any member may add.
    pub admitted: Vec<Bytes>,
}

/// Protocol marker in the MLS leaf. The MLS signature key is the sole device identity.
/// In particular a peer cannot delegate admission or administration through a certificate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Leaf {
    pub protocol: u32,
}

impl Default for Leaf {
    fn default() -> Self { Self { protocol: PROTOCOL } }
}

pub fn is_key(key: &[u8]) -> bool {
    <[u8; 32]>::try_from(key).is_ok_and(|key| VerifyingKey::from_bytes(&key).is_ok())
}

/// The core's own payloads. The plaintext of an MLS application message is JSON with a `type`; every type but these
/// is a chat's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Control {
    /// The sender asks to be removed: `sig` is its signature over `LEAVE ‖ group ‖ joined`, its membership's first epoch
    /// as 8 bytes, with which any member may commit its removal.
    Leave { sig: Bytes },
    /// An invite the sender made, recorded for the group: its hash, over the group, the sender's membership and what
    /// its secret gives (`Invited::new`), and when it expires (milliseconds).
    Invite { hash: Bytes, expires: u64 },
    /// The sender gave up on these seqs: each author is told of its own.
    Lost { lost: Vec<crate::peer::Seqs> },
}

impl Control {
    pub const TYPES: [&str; 3] = ["leave", "invite", "lost"];
}

/// A payload's `type`.
pub fn type_of(payload: &serde_json::Value) -> &str {
    payload["type"].as_str().unwrap_or_default()
}

/// Raw device fingerprint used for bare chat destinations and hex display.
pub fn fingerprint(key: &[u8]) -> [u8; 8] {
    use sha2::{Digest, Sha256};
    Sha256::digest(key)[..8].try_into().unwrap()
}

/// Terminal addresses in an encrypted chat payload. The device key comes from the
/// authenticated author, never from the return address.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteHeader {
    pub v: u8,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub src: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dst: Vec<(Bytes, String)>,
}

impl RouteHeader {
    /// Ignore an unknown or malformed optional header without losing the chat.
    pub fn decode(value: &Value) -> Option<Self> {
        let mut header = Self::deserialize(value).ok()?;
        if header.v != 1 || (!header.src.is_empty() && !crate::peer::route_id(&header.src)) { return None; }
        header.dst.retain(|(key, route)| key.0.len() == 32 && crate::peer::route_id(route));
        Some(header)
    }

    fn optional<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Self>, D::Error> {
        Ok(Self::decode(&Value::deserialize(d)?))
    }
}

/// A chat message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename = "message")]
pub struct ChatMessage {
    pub content: String,
    /// Fingerprints; empty addresses the group.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub to: Vec<Bytes>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub urgent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment: Option<Attachment>,
    /// When the sender sent it, by its clock: milliseconds since the Unix epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "RouteHeader::optional")]
    pub route: Option<RouteHeader>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attachment {
    pub name: String,
    pub data: Bytes,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_addresses_round_trip_and_bad_headers_leave_chat_intact() {
        let mut chat = serde_json::json!({
            "type":"message", "content":"hi",
            "route":{"v":1,"src":"0011223344556677","dst":[[Bytes(vec![1;32]),"aaaabbbbccccdddd"]]}
        });
        let decoded: ChatMessage = serde_json::from_value(chat.clone()).unwrap();
        assert_eq!(serde_json::to_value(decoded).unwrap(), chat);
        chat["route"]["dst"].as_array_mut().unwrap().push(serde_json::json!(["AQ","bad"]));
        let decoded: ChatMessage = serde_json::from_value(chat.clone()).unwrap();
        assert_eq!(decoded.route.unwrap().dst.len(), 1);
        for invalid in [serde_json::json!({"v":2}), serde_json::json!({"v":1,"src":"bad"}), Value::Null] {
            chat["route"] = invalid;
            let decoded: ChatMessage = serde_json::from_value(chat.clone()).unwrap();
            assert!(decoded.route.is_none());
            assert_eq!(decoded.content, "hi");
        }
    }

    #[test]
    fn wire_shapes_catch_all_and_forward_compat() {
        assert_eq!(serde_json::to_string(&Control::Leave { sig: Bytes(vec![1]) }).unwrap(), r#"{"type":"leave","sig":"AQ"}"#);
        assert_eq!(serde_json::to_string(&Control::Invite { hash: Bytes(vec![1]), expires: 42 }).unwrap(), r#"{"type":"invite","hash":"AQ","expires":42}"#);
        let message = ChatMessage { content: "hi".into(), to: vec![], urgent: false, attachment: None, sent_at: Some(5), route: None };
        assert_eq!(serde_json::to_string(&message).unwrap(), r#"{"type":"message","content":"hi","sent_at":5}"#);
        let service = Service::Serve { key: Bytes(vec![1]), domain: "localhost:8443".into(), rest: Default::default() };
        assert_eq!(serde_json::to_string(&service).unwrap(), r#"{"serve":{"key":"AQ","domain":"localhost:8443"}}"#);
        let mailbox = Carrier::Mailbox { url: "https://sf.example".into(), rest: Default::default() };
        assert_eq!(serde_json::to_string(&Carrier::Directory).unwrap(), r#""directory""#);
        assert_eq!(serde_json::to_string(&mailbox).unwrap(), r#"{"mailbox":{"url":"https://sf.example"}}"#);
        assert_eq!(serde_json::from_str::<Carrier>(r#""directory""#).unwrap(), Carrier::Directory);
        assert_eq!(serde_json::from_str::<Carrier>(r#"{"mailbox":{"url":"https://sf.example"}}"#).unwrap(), mailbox);

        let unknown_s: Service = serde_json::from_str(r#"{"s3":{"bucket":"b"}}"#).unwrap();
        assert!(matches!(unknown_s, Service::Newer(_)) && serde_json::to_string(&unknown_s).unwrap() == r#"{"s3":{"bucket":"b"}}"#);
        assert!(matches!(serde_json::from_str::<Service>(r#"{"serve":{"key":"AQ","domain":"Relay.example"}}"#).unwrap(), Service::Newer(_)));
        let unknown_c: Carrier = serde_json::from_str(r#"{"s3":{"bucket":"b"}}"#).unwrap();
        assert!(matches!(unknown_c, Carrier::Newer(_)) && serde_json::to_string(&unknown_c).unwrap() == r#"{"s3":{"bucket":"b"}}"#);
        assert!(matches!(serde_json::from_str::<Carrier>(r#""nostr""#).unwrap(), Carrier::Newer(_)));

        let text = r#"{"protocol":18,"carry":7,"update":86400,"membership":{"serve":{"key":"Ag","domain":"h.example","future":"t"}},"carrier":{"mailbox":{"url":"https://sf.example","future":1}},"admins":["AQ"],"admitted":[],"color":"red"}"#;
        let settings: Settings = serde_json::from_str(text).unwrap();
        let Service::Serve { rest, .. } = &settings.membership else { panic!("serve") };
        let Carrier::Mailbox { url, rest: c_rest } = &settings.carrier else { panic!("mailbox") };
        assert_eq!((&rest["future"], &settings.admins[..], url.as_str(), &c_rest["future"]), (&serde_json::json!("t"), &[Bytes(vec![1])][..], "https://sf.example", &serde_json::json!(1)));
        assert!(serde_json::from_str::<Leaf>(r#"{"device":null}"#).is_err());
        assert!(serde_json::from_str::<Leaf>(r#"{"protocol":18,"device":null}"#).is_err());
        assert_eq!(serde_json::to_string(&Leaf::default()).unwrap(), r#"{"protocol":18}"#);
    }

    #[test]
    fn only_device_signing_keys_are_accepted() {
        assert!(is_key(&ed25519_dalek::SigningKey::from_bytes(&[7;32]).verifying_key().to_bytes()));
        assert!(!is_key(&[2; 32]) && !is_key(&[4; 33]));
    }

    /// Golden-bytes test proving `Settings` JSON wire serialization matches `0.29.0` (`PROTOCOL = 18`) byte-for-byte
    /// for both `Carrier::Directory` and `Carrier::Mailbox` after removing `Subgroup` and making `carrier` non-optional.
    #[test]
    fn settings_v0290_json_wire_compatibility_golden() {
        const GOLDEN_DIR_JSON: &str = r#"{"protocol":18,"carry":7,"update":86400,"membership":{"serve":{"key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","domain":"relay.example.com"}},"carrier":"directory","admins":["AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"],"admitted":["AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM"]}"#;
        const GOLDEN_MB_JSON: &str = r#"{"protocol":18,"carry":7,"update":86400,"membership":{"serve":{"key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","domain":"relay.example.com"}},"carrier":{"mailbox":{"url":"https://sf.example"}},"admins":["AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"],"admitted":["AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM"]}"#;

        let dir = Settings {
            protocol: PROTOCOL,
            carry: 7,
            update: UPDATE,
            membership: Service::Serve {
                key: Bytes(vec![1; 32]),
                domain: "relay.example.com".into(),
                rest: Default::default(),
            },
            carrier: Carrier::Directory,
            admins: vec![Bytes(vec![2; 32])],
            admitted: vec![Bytes(vec![3; 32])],
        };
        let mb = Settings {
            carrier: Carrier::Mailbox { url: "https://sf.example".into(), rest: Default::default() },
            ..dir.clone()
        };
        assert_eq!(serde_json::to_string(&dir).unwrap(), GOLDEN_DIR_JSON);
        assert_eq!(serde_json::to_string(&mb).unwrap(), GOLDEN_MB_JSON);
        assert_eq!(serde_json::from_str::<Settings>(GOLDEN_DIR_JSON).unwrap(), dir);
        assert_eq!(serde_json::from_str::<Settings>(GOLDEN_MB_JSON).unwrap(), mb);
        // Unknown legacy `"subgroup": null` field from older producers deserializes cleanly.
        let legacy_with_null = format!(r#"{},"subgroup":null}}"#, GOLDEN_DIR_JSON.strip_suffix('}').unwrap());
        assert_eq!(serde_json::from_str::<Settings>(&legacy_with_null).unwrap(), dir);
    }
}
