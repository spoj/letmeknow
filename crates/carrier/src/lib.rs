//! Pluggable Store-and-Forward (`EnvelopeCarrier`) abstraction, HTTP/2 HTTPS mailbox client,
//! fail-closed TLS / proxy / SSRF egress builder, and in-memory test carrier.

pub mod http;
pub mod mailbox;
pub mod memory;

use std::{future::Future, pin::Pin, time::Duration};

use ed25519_dalek::SigningKey;
use lmk_proto::Bytes;
use serde::{Deserialize, Serialize};

pub use crate::{
    http::{
        EgressPolicy, HttpTransport, ProxyConfig, SafeDnsResolver, build_http_client,
        build_tls_config, build_tls_config_from_roots, check_carrier_url_egress,
        https_post_bounded, is_allowed_ip, parse_proxy_url, read_bounded_reply,
        resolve_proxy_from_env, resolve_proxy_with, root_store_from_pem,
        root_store_from_pem_path,
    },
    mailbox::{HttpMailboxCarrier, PULL_IDLE_TIMEOUT, PULL_TIMEOUT, PUT_TIMEOUT, WATCH_EXTRA},
    memory::MemoryCarrier,
};

/// Opaque per-(carrier, tag) progress cursor persisted by `lmk-node`.
///
/// Empty bytes ([`Cursor::empty`]) mean "start from the earliest retained envelope".
/// [`HttpMailboxCarrier`] and [`MemoryCarrier`] encode a big-endian `u64` sequence number.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Cursor(pub Bytes);

impl Cursor {
    /// Returns the initial empty cursor (sequence `0`).
    pub fn empty() -> Self {
        Self(Bytes(Vec::new()))
    }

    /// Whether this cursor has no bytes (initial position).
    pub fn is_empty(&self) -> bool {
        self.0.0.is_empty()
    }

    /// Encodes a `u64` sequence number into an 8-byte big-endian cursor.
    pub fn from_u64(seq: u64) -> Self {
        Self(Bytes(seq.to_be_bytes().to_vec()))
    }

    /// Decodes an empty cursor as `0` or an 8-byte big-endian cursor as `u64`.
    pub fn as_u64(&self) -> Result<u64, CarrierError> {
        if self.0.0.is_empty() {
            return Ok(0);
        }
        let bytes: [u8; 8] = self.0.0.as_slice().try_into().map_err(|_| {
            CarrierError::Protocol(format!(
                "invalid cursor length {} (expected 0 or 8 bytes)",
                self.0.0.len()
            ))
        })?;
        Ok(u64::from_be_bytes(bytes))
    }

    /// Borrows the raw cursor bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0.0
    }
}

/// One raw S&F envelope returned by [`EnvelopeCarrier::pull`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PulledItem {
    pub cursor: Cursor,
    pub wire: Vec<u8>,
}

/// One page returned by [`EnvelopeCarrier::pull`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PullPage {
    pub items: Vec<PulledItem>,
    pub next_cursor: Cursor,
    pub has_more: bool,
    pub store_epoch: Option<String>,
}

/// Result returned by [`EnvelopeCarrier::watch`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchResult {
    pub ready: Vec<([u8; 32], Cursor)>,
    pub store_epoch: Option<String>,
}

/// Cause reported by `507 Insufficient Storage` via the `X-Lmk-Full` response header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageFullScope {
    /// The targeted mailbox tag hit its byte or item cap (`X-Lmk-Full: tag`).
    Tag,
    /// Per-source live-byte cap (`source`), disk/free-space ceiling (`disk`), or unspecified `507`.
    Other,
}

/// Errors produced by an [`EnvelopeCarrier`] operation.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CarrierError {
    #[error("carrier transport error: {0}")]
    Transport(String),
    #[error("carrier request timed out")]
    Timeout,
    #[error("carrier rate limited")]
    RateLimited { retry_after: Option<Duration> },
    #[error("carrier overloaded")]
    Overloaded { retry_after: Option<Duration> },
    #[error("carrier storage full ({scope:?})")]
    StorageFull {
        scope: StorageFullScope,
        retry_after: Option<Duration>,
    },
    #[error("carrier rejected request (HTTP {0}): {1}")]
    Rejected(u16, String),
    #[error("carrier protocol error: {0}")]
    Protocol(String),
}

impl CarrierError {
    /// Whether this error should count toward tripping a per-URL circuit breaker.
    ///
    /// - `Transport`, `Timeout`, `Protocol`, `Rejected(3xx)`, endpoint-dead statuses
    ///   `Rejected(404 | 405 | 410)`, and `Rejected(>=500)` trip the breaker so a broken,
    ///   retired, disabled, or redirecting endpoint fails over.
    /// - `StorageFull` (507) does NOT trip the breaker: a full tag, per-source quota, or global
    ///   PUT ceiling must never blind `/sf/1/watch`, `/sf/1/pull`, or `EvictPull` for groups on
    ///   that carrier.
    /// - `RateLimited` (429) and `Overloaded` (503) honor `Retry-After` and do NOT trip the breaker.
    /// - Other `Rejected(4xx)` (e.g. `400`, `403`, `413`) do NOT trip the breaker.
    pub fn is_breaker_trip(&self) -> bool {
        match self {
            Self::Transport(_) | Self::Timeout | Self::Protocol(_) => true,
            Self::Rejected(status, _) => {
                *status >= 500 || (300..=399).contains(status) || matches!(status, 404 | 405 | 410)
            }
            Self::RateLimited { .. } | Self::Overloaded { .. } | Self::StorageFull { .. } => false,
        }
    }

    /// Whether this error is a tag-scoped `507 Insufficient Storage` (`X-Lmk-Full: tag`).
    pub fn is_tag_full(&self) -> bool {
        matches!(self, Self::StorageFull { scope: StorageFullScope::Tag, .. })
    }

    /// Returns the `507 Insufficient Storage` scope if this error is [`CarrierError::StorageFull`].
    pub fn storage_full_scope(&self) -> Option<StorageFullScope> {
        match self {
            Self::StorageFull { scope, .. } => Some(*scope),
            _ => None,
        }
    }

    /// Returns the server-advised backoff duration if this error carries `Retry-After`
    /// ([`CarrierError::RateLimited`], [`CarrierError::Overloaded`], or [`CarrierError::StorageFull`]).
    ///
    /// Note: for [`CarrierError::StorageFull`], `Retry-After` applies only to PUT retries on the
    /// affected tag or quota and must NOT block `/sf/1/pull` or `/sf/1/watch` on the carrier URL.
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::RateLimited { retry_after }
            | Self::Overloaded { retry_after }
            | Self::StorageFull { retry_after, .. } => *retry_after,
            _ => None,
        }
    }
}

/// Boxed `Send` future returned by [`EnvelopeCarrier`] methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Pluggable blind Store-and-Forward carrier for stepped-bucket encrypted envelopes.
pub trait EnvelopeCarrier: Send + Sync + 'static {
    /// Uploads one stepped-bucket `wire` envelope to `tag` using precomputed Ed25519 write
    /// authentication `(write_pk, put_sig)` (from [`lmk_proto::sf::put_signature_bytes`]).
    /// Returns the server's `X-Lmk-Store-Epoch` value if present.
    fn put_signed<'a>(
        &'a self,
        tag: &'a [u8; 32],
        write_pk: &'a [u8; 32],
        put_sig: &'a [u8; 64],
        wire: Vec<u8>,
    ) -> BoxFuture<'a, Result<Option<String>, CarrierError>>;

    /// Uploads one stepped-bucket `wire` envelope to `tag`, authenticated by `auth`.
    /// Thin wrapper over [`EnvelopeCarrier::put_signed`].
    /// Returns the server's `X-Lmk-Store-Epoch` value if present.
    fn put<'a>(
        &'a self,
        tag: &'a [u8; 32],
        auth: &'a SigningKey,
        wire: Vec<u8>,
    ) -> BoxFuture<'a, Result<Option<String>, CarrierError>> {
        let (write_pk, put_sig) = lmk_proto::sf::put_signature_bytes(auth, tag, &wire);
        Box::pin(async move { self.put_signed(tag, &write_pk, &put_sig, wire).await })
    }

    /// Pulls up to `limit` envelopes strictly after `cursor` for `tag`.
    fn pull<'a>(
        &'a self,
        tag: &'a [u8; 32],
        cursor: &'a Cursor,
        limit: usize,
    ) -> BoxFuture<'a, Result<PullPage, CarrierError>>;

    /// Long-polls up to `timeout` until any of `tags` has a head strictly greater than its `Cursor`.
    fn watch<'a>(
        &'a self,
        tags: &'a [([u8; 32], Cursor)],
        timeout: Duration,
    ) -> BoxFuture<'a, Result<WatchResult, CarrierError>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_round_trips_and_validates_length() {
        assert!(Cursor::empty().is_empty());
        assert_eq!(Cursor::empty().as_u64().unwrap(), 0);
        assert_eq!(Cursor::default(), Cursor::empty());

        for seq in [0u64, 1, 42, u32::MAX as u64, u64::MAX] {
            let c = Cursor::from_u64(seq);
            assert!(!c.is_empty());
            assert_eq!(c.as_bytes().len(), 8);
            assert_eq!(c.as_u64().unwrap(), seq);
            let json = serde_json::to_string(&c).unwrap();
            let back: Cursor = serde_json::from_str(&json).unwrap();
            assert_eq!(back, c);
        }

        let bad = Cursor(Bytes(vec![1, 2, 3]));
        assert!(matches!(bad.as_u64(), Err(CarrierError::Protocol(_))));
    }

    #[test]
    fn breaker_trip_classification() {
        assert!(CarrierError::Transport("reset".into()).is_breaker_trip());
        assert!(CarrierError::Timeout.is_breaker_trip());
        assert!(CarrierError::Protocol("bad frame".into()).is_breaker_trip());
        assert!(CarrierError::Rejected(302, "redirect".into()).is_breaker_trip());
        assert!(CarrierError::Rejected(404, "not found".into()).is_breaker_trip());
        assert!(CarrierError::Rejected(405, "method not allowed".into()).is_breaker_trip());
        assert!(CarrierError::Rejected(410, "gone".into()).is_breaker_trip());
        assert!(CarrierError::Rejected(502, "bad gateway".into()).is_breaker_trip());

        // Opus N2: 507 StorageFull (both Tag and Other) MUST NEVER trip the per-URL breaker.
        let sf_tag = CarrierError::StorageFull {
            scope: StorageFullScope::Tag,
            retry_after: Some(Duration::from_secs(60)),
        };
        assert!(!sf_tag.is_breaker_trip());
        assert!(sf_tag.is_tag_full());
        assert_eq!(sf_tag.storage_full_scope(), Some(StorageFullScope::Tag));
        assert_eq!(sf_tag.retry_after(), Some(Duration::from_secs(60)));

        let sf_other = CarrierError::StorageFull {
            scope: StorageFullScope::Other,
            retry_after: None,
        };
        assert!(!sf_other.is_breaker_trip());
        assert!(!sf_other.is_tag_full());
        assert_eq!(sf_other.storage_full_scope(), Some(StorageFullScope::Other));
        assert_eq!(sf_other.retry_after(), None);

        let rl = CarrierError::RateLimited { retry_after: Some(Duration::from_secs(7)) };
        assert!(!rl.is_breaker_trip());
        assert!(!rl.is_tag_full());
        assert_eq!(rl.storage_full_scope(), None);
        assert_eq!(rl.retry_after(), Some(Duration::from_secs(7)));
        let ov = CarrierError::Overloaded { retry_after: Some(Duration::from_secs(12)) };
        assert!(!ov.is_breaker_trip());
        assert_eq!(ov.retry_after(), Some(Duration::from_secs(12)));
        let ov_none = CarrierError::Overloaded { retry_after: None };
        assert!(!ov_none.is_breaker_trip());
        assert_eq!(ov_none.retry_after(), None);
        assert!(!CarrierError::Rejected(400, "bad request".into()).is_breaker_trip());
        assert!(!CarrierError::Rejected(403, "forbidden".into()).is_breaker_trip());
        assert!(!CarrierError::Rejected(413, "too large".into()).is_breaker_trip());
    }
}
