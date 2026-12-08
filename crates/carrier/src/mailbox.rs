//! HTTPS Store-and-Forward mailbox client (`POST /sf/1/{put,pull,watch}`) implementing [`EnvelopeCarrier`].

use std::{
    collections::{HashMap, HashSet},
    fmt,
    time::Duration,
};

use anyhow::Result;
use lmk_proto::sf;
use reqwest::{StatusCode, header::HeaderMap};
use sha2::{Digest, Sha256};

use crate::{
    BoxFuture, CarrierError, Cursor, EgressPolicy, EnvelopeCarrier, HttpTransport, PullPage,
    PulledItem, StorageFullScope, WatchResult, http::check_carrier_url_egress,
};

/// Default per-request timeout for `POST /sf/1/put` (covers up to `16 MiB + 64 KiB` uploads over Tor/slow links).
pub const PUT_TIMEOUT: Duration = Duration::from_secs(120);
/// Default per-request timeout for `POST /sf/1/pull` (covers up to `16 MiB + 128 KiB` downloads).
pub const PULL_TIMEOUT: Duration = Duration::from_secs(180);
/// Default idle timeout for `POST /sf/1/pull` (waiting for response headers, then between nonempty body chunks).
pub const PULL_IDLE_TIMEOUT: Duration = Duration::from_secs(20);
/// Extra margin added on top of `WatchRequest.timeout_ms` for `POST /sf/1/watch`.
pub const WATCH_EXTRA: Duration = Duration::from_secs(30);

const PUT_RESP_MAX_BYTES: usize = 64 << 10;
const WATCH_RESP_MAX_BYTES: usize = 256 << 10;
const STORE_EPOCH_HEX_LEN: usize = 16;
const MIN_RETRY_AFTER_SECS: u64 = 1;
const MAX_RETRY_AFTER_SECS: u64 = 3600;
const DEFAULT_RETRY_AFTER: Duration = Duration::from_secs(30);

/// HTTPS Store-and-Forward client speaking `/sf/1/{put,pull,watch}` over a preconfigured `reqwest::Client`.
#[derive(Clone)]
pub struct HttpMailboxCarrier {
    client: reqwest::Client,
    base_url: String,
    put_timeout: Duration,
    pull_timeout: Duration,
    pull_idle_timeout: Duration,
    watch_extra: Duration,
}

impl fmt::Debug for HttpMailboxCarrier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpMailboxCarrier")
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

impl HttpMailboxCarrier {
    /// Creates a new mailbox carrier after validating `base_url` against Layer 1 syntax and Layer 2 `egress`.
    pub fn new(
        client: reqwest::Client,
        base_url: impl AsRef<str>,
        egress: EgressPolicy,
    ) -> Result<Self> {
        let base_url = check_carrier_url_egress(base_url.as_ref(), egress)?;
        Ok(Self {
            client,
            base_url,
            put_timeout: PUT_TIMEOUT,
            pull_timeout: PULL_TIMEOUT,
            pull_idle_timeout: PULL_IDLE_TIMEOUT,
            watch_extra: WATCH_EXTRA,
        })
    }

    /// Creates a new mailbox carrier from a bundled [`HttpTransport`], ensuring URL egress
    /// validation always matches the transport's [`EgressPolicy`].
    pub fn from_transport(transport: &HttpTransport, base_url: impl AsRef<str>) -> Result<Self> {
        Self::new(transport.client().clone(), base_url, transport.egress())
    }

    /// Returns the canonical validated base URL (`https://<domain>`).
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Overrides per-request timeouts (e.g., for fast unit tests).
    pub fn with_timeouts(mut self, put: Duration, pull: Duration, watch_extra: Duration) -> Self {
        self.put_timeout = put;
        self.pull_timeout = pull;
        self.watch_extra = watch_extra;
        self
    }

    #[cfg(test)]
    fn with_pull_idle_timeout(mut self, idle: Duration) -> Self {
        self.pull_idle_timeout = idle;
        self
    }

    async fn put_signed_inner(
        &self,
        tag: &[u8; 32],
        write_pk: &[u8; 32],
        put_sig: &[u8; 64],
        wire: Vec<u8>,
    ) -> Result<Option<String>, CarrierError> {
        if !sf::is_valid_bucket(wire.len()) {
            return Err(CarrierError::Protocol(format!(
                "envelope length {} is not a valid S&F bucket",
                wire.len()
            )));
        }
        if sf::tag_from_pk(write_pk) != *tag {
            return Err(CarrierError::Protocol(
                "signing key public key does not match mailbox tag".into(),
            ));
        }

        let expected_sha256: [u8; 32] = Sha256::digest(&wire).into();
        let expected_sha256_hex = hex::encode(expected_sha256);

        let url = format!("{}/sf/1/put", self.base_url);
        let mut resp = self
            .client
            .post(&url)
            .header(sf::HEADER_TAG, hex::encode(tag))
            .header(sf::HEADER_PK, hex::encode(write_pk))
            .header(sf::HEADER_SIG, hex::encode(put_sig))
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(wire)
            .timeout(self.put_timeout)
            .send()
            .await
            .map_err(map_reqwest_err)?;

        let status = resp.status();
        if status != StatusCode::OK {
            return Err(map_status_error(status, resp.headers()));
        }

        let store_epoch = extract_store_epoch(resp.headers())?;
        let body = read_bounded(&mut resp, PUT_RESP_MAX_BYTES, None).await?;
        let parsed: sf::PutResponse = serde_json::from_slice(&body)
            .map_err(|e| CarrierError::Protocol(format!("invalid put response JSON: {e}")))?;

        if parsed.seq == 0 {
            return Err(CarrierError::Protocol("put response seq must be positive".into()));
        }
        if parsed.sha256 != expected_sha256_hex {
            return Err(CarrierError::Protocol("put response sha256 mismatch".into()));
        }

        Ok(store_epoch)
    }

    async fn pull_inner(
        &self,
        tag: &[u8; 32],
        cursor: &Cursor,
        limit: usize,
    ) -> Result<PullPage, CarrierError> {
        if limit == 0 {
            return Err(CarrierError::Protocol("pull limit must be at least 1".into()));
        }
        let after = cursor.as_u64()?;
        let effective_limit =
            u32::try_from(limit).unwrap_or(sf::SF_PULL_MAX_LIMIT).min(sf::SF_PULL_MAX_LIMIT);

        let req = sf::PullRequest {
            tag: hex::encode(tag),
            after,
            limit: effective_limit,
        };
        let req_bytes = serde_json::to_vec(&req)
            .map_err(|e| CarrierError::Protocol(format!("encoding pull request: {e}")))?;

        let url = format!("{}/sf/1/pull", self.base_url);
        let idle_timeout = self.pull_idle_timeout.min(self.pull_timeout);
        let mut resp = tokio::time::timeout(
            idle_timeout,
            self.client
                .post(&url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(req_bytes)
                .timeout(self.pull_timeout)
                .send(),
        )
        .await
        .map_err(|_| CarrierError::Timeout)?
        .map_err(map_reqwest_err)?;

        let status = resp.status();
        if status != StatusCode::OK {
            return Err(map_status_error(status, resp.headers()));
        }

        let store_epoch = extract_store_epoch(resp.headers())?;
        let body = read_bounded(&mut resp, sf::SF_PULL_MAX_BYTES, Some(idle_timeout)).await?;
        let (next_seq, has_more, raw_items) = sf::decode_pull_response(&body)
            .map_err(|e| CarrierError::Protocol(format!("invalid pull response: {e}")))?;

        if raw_items.len() > effective_limit as usize {
            return Err(CarrierError::Protocol(format!(
                "pull response returned {} items exceeding requested limit {effective_limit}",
                raw_items.len()
            )));
        }
        if next_seq < after {
            return Err(CarrierError::Protocol(format!(
                "pull response next_seq {next_seq} regressed below requested cursor {after}"
            )));
        }
        if next_seq > i64::MAX as u64 {
            return Err(CarrierError::Protocol(format!(
                "pull response next_seq {next_seq} exceeds maximum valid sequence {}",
                i64::MAX
            )));
        }
        if raw_items.is_empty() && has_more {
            return Err(CarrierError::Protocol(
                "pull response set has_more on an empty page".into(),
            ));
        }
        if let Some(&(last_seq, _)) = raw_items.last()
            && next_seq != last_seq
        {
            return Err(CarrierError::Protocol(format!(
                "pull response next_seq {next_seq} does not match last item seq {last_seq}"
            )));
        }

        let mut items = Vec::with_capacity(raw_items.len());
        for (seq, wire) in raw_items {
            if seq <= after {
                return Err(CarrierError::Protocol(format!(
                    "pull response returned seq {seq} not greater than requested cursor {after}"
                )));
            }
            items.push(PulledItem { cursor: Cursor::from_u64(seq), wire });
        }

        Ok(PullPage {
            items,
            next_cursor: Cursor::from_u64(next_seq),
            has_more,
            store_epoch,
        })
    }

    async fn watch_inner(
        &self,
        tags: &[([u8; 32], Cursor)],
        timeout: Duration,
    ) -> Result<WatchResult, CarrierError> {
        if tags.is_empty() {
            return Err(CarrierError::Protocol("watch requires at least 1 tag".into()));
        }
        if tags.len() > sf::SF_WATCH_MAX_TAGS {
            return Err(CarrierError::Protocol(format!(
                "watch tag count {} exceeds maximum {}",
                tags.len(),
                sf::SF_WATCH_MAX_TAGS
            )));
        }

        let mut requested: HashMap<[u8; 32], u64> = HashMap::with_capacity(tags.len());
        let mut wire_tags = Vec::with_capacity(tags.len());
        for (tag, cursor) in tags {
            let after = cursor.as_u64()?;
            if requested.insert(*tag, after).is_some() {
                return Err(CarrierError::Protocol("duplicate tag in watch request".into()));
            }
            wire_tags.push(sf::WatchTag { tag: hex::encode(tag), after });
        }

        let timeout_ms = u64::try_from(timeout.as_millis())
            .unwrap_or(u64::MAX)
            .min(sf::SF_WATCH_MAX_TIMEOUT_MS);
        let req = sf::WatchRequest { tags: wire_tags, timeout_ms };
        let req_bytes = serde_json::to_vec(&req)
            .map_err(|e| CarrierError::Protocol(format!("encoding watch request: {e}")))?;

        let http_timeout = Duration::from_millis(timeout_ms).saturating_add(self.watch_extra);
        let url = format!("{}/sf/1/watch", self.base_url);
        let mut resp = self
            .client
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(req_bytes)
            .timeout(http_timeout)
            .send()
            .await
            .map_err(map_reqwest_err)?;

        let status = resp.status();
        if status != StatusCode::OK {
            return Err(map_status_error(status, resp.headers()));
        }

        let store_epoch = extract_store_epoch(resp.headers())?;
        let body = read_bounded(&mut resp, WATCH_RESP_MAX_BYTES, None).await?;
        let parsed: sf::WatchResponse = serde_json::from_slice(&body)
            .map_err(|e| CarrierError::Protocol(format!("invalid watch response JSON: {e}")))?;

        let mut seen = HashSet::with_capacity(parsed.ready.len());
        let mut ready = Vec::with_capacity(parsed.ready.len());
        for item in parsed.ready {
            let decoded = hex::decode(&item.tag)
                .map_err(|e| CarrierError::Protocol(format!("invalid watch response tag hex: {e}")))?;
            let tag: [u8; 32] = decoded
                .try_into()
                .map_err(|_| CarrierError::Protocol("watch response tag must be 32 bytes".into()))?;
            let Some(&after) = requested.get(&tag) else {
                return Err(CarrierError::Protocol(
                    "watch response contained unsolicited tag".into(),
                ));
            };
            if item.head <= after {
                return Err(CarrierError::Protocol(format!(
                    "watch response returned head {} not greater than requested cursor {after}",
                    item.head
                )));
            }
            if !seen.insert(tag) {
                return Err(CarrierError::Protocol(
                    "watch response contained duplicate tag".into(),
                ));
            }
            ready.push((tag, Cursor::from_u64(item.head)));
        }

        Ok(WatchResult { ready, store_epoch })
    }
}

impl EnvelopeCarrier for HttpMailboxCarrier {
    fn put_signed<'a>(
        &'a self,
        tag: &'a [u8; 32],
        write_pk: &'a [u8; 32],
        put_sig: &'a [u8; 64],
        wire: Vec<u8>,
    ) -> BoxFuture<'a, Result<Option<String>, CarrierError>> {
        Box::pin(async move { self.put_signed_inner(tag, write_pk, put_sig, wire).await })
    }

    fn pull<'a>(
        &'a self,
        tag: &'a [u8; 32],
        cursor: &'a Cursor,
        limit: usize,
    ) -> BoxFuture<'a, Result<PullPage, CarrierError>> {
        Box::pin(async move { self.pull_inner(tag, cursor, limit).await })
    }

    fn watch<'a>(
        &'a self,
        tags: &'a [([u8; 32], Cursor)],
        timeout: Duration,
    ) -> BoxFuture<'a, Result<WatchResult, CarrierError>> {
        Box::pin(async move { self.watch_inner(tags, timeout).await })
    }
}

fn extract_store_epoch(headers: &HeaderMap) -> Result<Option<String>, CarrierError> {
    let Some(raw) = headers.get(sf::HEADER_STORE_EPOCH) else {
        return Ok(None);
    };
    let s = raw
        .to_str()
        .map_err(|_| CarrierError::Protocol("non-ASCII x-lmk-store-epoch header".into()))?;
    if s.len() != STORE_EPOCH_HEX_LEN || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(CarrierError::Protocol(
            "malformed x-lmk-store-epoch header (expected 16 lowercase hex chars)".into(),
        ));
    }
    Ok(Some(s.to_owned()))
}

trait ChunkSource {
    fn next_chunk(
        &mut self,
    ) -> impl std::future::Future<Output = Result<Option<impl AsRef<[u8]>>, CarrierError>>;
}

impl ChunkSource for reqwest::Response {
    async fn next_chunk(&mut self) -> Result<Option<impl AsRef<[u8]>>, CarrierError> {
        self.chunk().await.map_err(map_reqwest_err)
    }
}

async fn read_chunks_bounded<S: ChunkSource>(
    source: &mut S,
    max_bytes: usize,
    idle_timeout: Option<Duration>,
) -> Result<Vec<u8>, CarrierError> {
    let mut buf = Vec::new();
    let mut idle_deadline = idle_timeout.map(|d| tokio::time::Instant::now() + d);
    loop {
        let next = match idle_deadline {
            Some(deadline) => tokio::time::timeout_at(deadline, source.next_chunk())
                .await
                .map_err(|_| CarrierError::Timeout)?,
            None => source.next_chunk().await,
        };
        let Some(chunk) = next? else {
            break;
        };
        let bytes = chunk.as_ref();
        if bytes.is_empty() {
            continue;
        }
        if let Some(d) = idle_timeout {
            idle_deadline = Some(tokio::time::Instant::now() + d);
        }
        if buf.len().saturating_add(bytes.len()) > max_bytes {
            return Err(CarrierError::Protocol(format!(
                "response body exceeded limit {max_bytes}"
            )));
        }
        buf.extend_from_slice(bytes);
    }
    Ok(buf)
}

async fn read_bounded(
    resp: &mut reqwest::Response,
    max_bytes: usize,
    idle_timeout: Option<Duration>,
) -> Result<Vec<u8>, CarrierError> {
    if let Some(cl) = resp.content_length()
        && cl > max_bytes as u64
    {
        return Err(CarrierError::Protocol(format!(
            "response Content-Length {cl} exceeds limit {max_bytes}"
        )));
    }
    read_chunks_bounded(resp, max_bytes, idle_timeout).await
}

fn map_reqwest_err(err: reqwest::Error) -> CarrierError {
    if err.is_timeout() {
        CarrierError::Timeout
    } else {
        CarrierError::Transport(err.without_url().to_string())
    }
}

fn parse_retry_after_opt(headers: &HeaderMap) -> Option<Duration> {
    headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|secs| Duration::from_secs(secs.clamp(MIN_RETRY_AFTER_SECS, MAX_RETRY_AFTER_SECS)))
}

fn map_status_error(status: StatusCode, headers: &HeaderMap) -> CarrierError {
    match status.as_u16() {
        429 => CarrierError::RateLimited {
            retry_after: Some(parse_retry_after_opt(headers).unwrap_or(DEFAULT_RETRY_AFTER)),
        },
        503 => CarrierError::Overloaded {
            retry_after: Some(parse_retry_after_opt(headers).unwrap_or(DEFAULT_RETRY_AFTER)),
        },
        507 => {
            let scope = match headers
                .get(sf::HEADER_FULL)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
            {
                Some(v) if v.eq_ignore_ascii_case("tag") => StorageFullScope::Tag,
                _ => StorageFullScope::Other,
            };
            CarrierError::StorageFull {
                scope,
                retry_after: parse_retry_after_opt(headers),
            }
        }
        408 => CarrierError::Timeout,
        500..=599 => CarrierError::Transport(format!("HTTP {}", status.as_u16())),
        300..=399 => {
            CarrierError::Protocol(format!("unexpected HTTP {} redirect", status.as_u16()))
        }
        400..=499 => CarrierError::Rejected(
            status.as_u16(),
            status.canonical_reason().unwrap_or("client error").to_owned(),
        ),
        code => CarrierError::Protocol(format!("unexpected HTTP status {code}")),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        future::Future,
        pin::Pin,
        sync::{Arc, Mutex, OnceLock},
        task::{Context, Poll},
    };

    use bytes::Bytes as HyperBytes;
    use http_body_util::{BodyExt, Full};
    use hyper::{
        Request, Response,
        body::{Body, Frame, Incoming},
        service::service_fn,
    };
    use hyper_util::{
        rt::{TokioExecutor, TokioIo},
        server::conn::auto::Builder as AutoBuilder,
    };
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;
    use crate::{
        http::{build_http_client, build_tls_config},
        memory::MemoryCarrier,
    };

    fn test_tls_material() -> (TlsAcceptor, &'static str) {
        static CERT: OnceLock<(Arc<rustls::ServerConfig>, String)> = OnceLock::new();
        let (cfg, pem) = CERT.get_or_init(|| {
            let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let key = rustls_pki_types::PrivateKeyDer::Pkcs8(ck.signing_key.serialize_der().into());
            let mut server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![ck.cert.der().clone()], key)
            .unwrap();
            server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            (Arc::new(server_cfg), ck.cert.pem())
        });
        (TlsAcceptor::from(cfg.clone()), pem.as_str())
    }

    async fn start_tls_server<B, F, Fut>(handler: F) -> (String, &'static str, tokio::task::JoinHandle<()>)
    where
        B: Body<Data = HyperBytes, Error = std::convert::Infallible> + Send + Unpin + 'static,
        F: Fn(Request<HyperBytes>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Response<B>> + Send + 'static,
    {
        let (acceptor, cert_pem) = test_tls_material();
        let handler = Arc::new(handler);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (acceptor, handler) = (acceptor.clone(), handler.clone());
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(stream).await else { return };
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let handler = handler.clone();
                        async move {
                            let (parts, body) = req.into_parts();
                            let bytes = body.collect().await.map(|c| c.to_bytes()).unwrap_or_default();
                            Ok::<_, std::convert::Infallible>(handler(Request::from_parts(parts, bytes)).await)
                        }
                    });
                    let _ = AutoBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                });
            }
        });
        (format!("https://localhost:{port}"), cert_pem, handle)
    }

    fn loopback_carrier(base_url: &str, cert_pem: &str) -> HttpMailboxCarrier {
        let tls = build_tls_config(Some(cert_pem.as_bytes())).unwrap();
        let transport = HttpTransport::new(tls, EgressPolicy::AllowLoopback, None).unwrap();
        HttpMailboxCarrier::from_transport(&transport, base_url).unwrap()
    }

    #[tokio::test]
    async fn http_mailbox_round_trip_over_h2_tls() {
        let mem = MemoryCarrier::new();
        let versions = Arc::new(Mutex::new(Vec::new()));
        let (mem_s, vers_s) = (mem.clone(), versions.clone());
        let (base_url, cert_pem, server) = start_tls_server(move |req: Request<HyperBytes>| {
            let (mem, seen) = (mem_s.clone(), vers_s.clone());
            async move {
                seen.lock().unwrap().push(req.version());
                match req.uri().path() {
                    "/sf/1/put" => {
                        let hex_hdr = |k| req.headers().get(k).unwrap().to_str().unwrap();
                        let tag: [u8; 32] = hex::decode(hex_hdr(sf::HEADER_TAG)).unwrap().try_into().unwrap();
                        let pk: [u8; 32] = hex::decode(hex_hdr(sf::HEADER_PK)).unwrap().try_into().unwrap();
                        let sig: [u8; 64] = hex::decode(hex_hdr(sf::HEADER_SIG)).unwrap().try_into().unwrap();
                        let body = req.into_body().to_vec();
                        let sha: [u8; 32] = Sha256::digest(&body).into();
                        if !sf::verify_put(&pk, &tag, &sha, &sig) {
                            return Response::builder().status(403).body(Full::new(HyperBytes::new())).unwrap();
                        }
                        let (seq, epoch) = mem.insert_raw_for_test(&tag, body);
                        let resp_json = serde_json::to_vec(&sf::PutResponse { seq, sha256: hex::encode(sha) }).unwrap();
                        Response::builder()
                            .status(200)
                            .header(sf::HEADER_STORE_EPOCH, epoch)
                            .body(Full::new(HyperBytes::from(resp_json)))
                            .unwrap()
                    }
                    "/sf/1/pull" => {
                        let p: sf::PullRequest = serde_json::from_slice(req.body()).unwrap();
                        let tag: [u8; 32] = hex::decode(&p.tag).unwrap().try_into().unwrap();
                        let page = mem.pull(&tag, &Cursor::from_u64(p.after), p.limit as usize).await.unwrap();
                        let items: Vec<(u64, &[u8])> = page
                            .items
                            .iter()
                            .map(|it| (it.cursor.as_u64().unwrap(), it.wire.as_slice()))
                            .collect();
                        let enc = sf::encode_pull_response(page.next_cursor.as_u64().unwrap(), page.has_more, &items).unwrap();
                        Response::builder()
                            .status(200)
                            .header(sf::HEADER_STORE_EPOCH, page.store_epoch.unwrap())
                            .body(Full::new(HyperBytes::from(enc)))
                            .unwrap()
                    }
                    "/sf/1/watch" => {
                        let p: sf::WatchRequest = serde_json::from_slice(req.body()).unwrap();
                        let tags: Vec<_> = p
                            .tags
                            .into_iter()
                            .map(|wt| (hex::decode(&wt.tag).unwrap().try_into().unwrap(), Cursor::from_u64(wt.after)))
                            .collect();
                        let res = mem.watch(&tags, Duration::from_millis(p.timeout_ms)).await.unwrap();
                        let ready = res
                            .ready
                            .into_iter()
                            .map(|(tag, c)| sf::WatchReady { tag: hex::encode(tag), head: c.as_u64().unwrap() })
                            .collect();
                        Response::builder()
                            .status(200)
                            .header(sf::HEADER_STORE_EPOCH, res.store_epoch.unwrap())
                            .body(Full::new(HyperBytes::from(serde_json::to_vec(&sf::WatchResponse { ready }).unwrap())))
                            .unwrap()
                    }
                    _ => Response::builder().status(404).body(Full::new(HyperBytes::new())).unwrap(),
                }
            }
        })
        .await;

        let tls = build_tls_config(Some(cert_pem.as_bytes())).unwrap();
        let client = build_http_client(tls, EgressPolicy::AllowLoopback, None).unwrap();
        assert!(HttpMailboxCarrier::new(client.clone(), &base_url, EgressPolicy::PublicOnly).is_err());

        let carrier = HttpMailboxCarrier::new(client, &base_url, EgressPolicy::AllowLoopback).unwrap();
        assert_eq!(carrier.base_url(), base_url);
        assert!(format!("{carrier:?}").contains("HttpMailboxCarrier"));

        let keys = sf::CarrierKeys::from_ikm(&[0x42; 32]);
        let w1 = sf::seal_v1(&keys.tag, &keys.outer_aead_key, &keys.nonce_key, sf::SF_KIND_HELD_INLINE, b"hello").unwrap();
        let w2 = sf::seal_v1(&keys.tag, &keys.outer_aead_key, &keys.nonce_key, sf::SF_KIND_INTRO, b"intro").unwrap();
        let (pk, sig) = sf::put_signature_bytes(&keys.write_sk, &keys.tag, &w1);
        let epoch1 = carrier.put_signed(&keys.tag, &pk, &sig, w1.clone()).await.unwrap();
        assert_eq!(epoch1.as_deref(), Some(mem.store_epoch().as_str()));

        let mut bad_sig = sig;
        bad_sig[0] ^= 1;
        assert!(matches!(carrier.put_signed(&keys.tag, &pk, &bad_sig, w1.clone()).await, Err(CarrierError::Rejected(403, _))));

        let (cw, tw) = (carrier.clone(), keys.tag);
        let watch_task = tokio::spawn(async move { cw.watch(&[(tw, Cursor::from_u64(1))], Duration::from_secs(5)).await });
        tokio::time::sleep(Duration::from_millis(30)).await;
        carrier.put(&keys.tag, &keys.write_sk, w2.clone()).await.unwrap();
        let wres = watch_task.await.unwrap().unwrap();
        assert_eq!((wres.ready, wres.store_epoch), (vec![(keys.tag, Cursor::from_u64(2))], epoch1));

        let p1 = carrier.pull(&keys.tag, &Cursor::empty(), 1).await.unwrap();
        assert!(p1.has_more && p1.items.len() == 1 && p1.items[0].wire == w1 && p1.next_cursor == Cursor::from_u64(1));
        let p2 = carrier.pull(&keys.tag, &p1.next_cursor, 10).await.unwrap();
        assert!(!p2.has_more && p2.items.len() == 1 && p2.items[0].wire == w2 && p2.next_cursor == Cursor::from_u64(2));
        assert!(versions.lock().unwrap().iter().all(|v| *v == hyper::Version::HTTP_2));
        server.abort();
    }

    #[tokio::test]
    async fn http_mailbox_status_mapping_validation_and_limits() {
        #[derive(Clone, Default)]
        struct Reply {
            code: u16,
            retry: Option<&'static str>,
            full: Option<&'static str>,
            epoch: Option<&'static str>,
            body: Vec<u8>,
        }
        let reply = Arc::new(Mutex::new(Reply::default()));
        let observed_timeout = Arc::new(Mutex::new(None::<u64>));
        let (rep_s, obs_s) = (reply.clone(), observed_timeout.clone());
        let (base_url, cert_pem, server) = start_tls_server(move |req: Request<HyperBytes>| {
            let (rep, obs) = (rep_s.clone(), obs_s.clone());
            async move {
                if req.uri().path() == "/sf/1/watch"
                    && let Ok(w) = serde_json::from_slice::<sf::WatchRequest>(req.body())
                {
                    *obs.lock().unwrap() = Some(w.timeout_ms);
                }
                let r = rep.lock().unwrap().clone();
                let mut b = Response::builder().status(r.code);
                if let Some(ra) = r.retry { b = b.header("retry-after", ra); }
                if let Some(f) = r.full { b = b.header(sf::HEADER_FULL, f); }
                if let Some(e) = r.epoch { b = b.header(sf::HEADER_STORE_EPOCH, e); }
                if r.code == 302 { b = b.header("location", "https://169.254.169.254/"); }
                b.body(Full::new(HyperBytes::from(r.body))).unwrap()
            }
        })
        .await;

        let carrier = loopback_carrier(&base_url, cert_pem);
        let keys = sf::CarrierKeys::from_ikm(&[0x09; 32]);
        let other = sf::CarrierKeys::from_ikm(&[0x10; 32]);
        let wire = vec![0x11u8; sf::SF_BUCKETS[0]];

        // Client-side validation: bad bucket, wrong key, limit=0, empty/dup/>max watch tags.
        assert!(matches!(carrier.put(&keys.tag, &keys.write_sk, vec![0u8; 100]).await, Err(CarrierError::Protocol(_))));
        assert!(matches!(carrier.put(&keys.tag, &other.write_sk, wire.clone()).await, Err(CarrierError::Protocol(_))));
        assert!(matches!(carrier.pull(&keys.tag, &Cursor::empty(), 0).await, Err(CarrierError::Protocol(_))));
        assert!(matches!(carrier.watch(&[], Duration::from_secs(1)).await, Err(CarrierError::Protocol(_))));
        assert!(matches!(carrier.watch(&[(keys.tag, Cursor::empty()), (keys.tag, Cursor::empty())], Duration::from_secs(1)).await, Err(CarrierError::Protocol(_))));
        let too_many: Vec<_> = (0..=sf::SF_WATCH_MAX_TAGS).map(|i| ([i as u8; 32], Cursor::empty())).collect();
        assert!(matches!(carrier.watch(&too_many, Duration::from_secs(1)).await, Err(CarrierError::Protocol(_))));

        // Table-driven HTTP status mapping, Retry-After clamping, X-Lmk-Full scope, and breaker trips.
        type StatusCase = (u16, Option<&'static str>, Option<&'static str>, CarrierError, bool);
        let status_cases: &[StatusCase] = &[
            (429, Some("17"), None, CarrierError::RateLimited { retry_after: Some(Duration::from_secs(17)) }, false),
            (429, Some("0"), None, CarrierError::RateLimited { retry_after: Some(Duration::from_secs(1)) }, false),
            (429, Some("999999999999999"), None, CarrierError::RateLimited { retry_after: Some(Duration::from_secs(3600)) }, false),
            (429, None, None, CarrierError::RateLimited { retry_after: Some(Duration::from_secs(30)) }, false),
            (429, Some("Wed, 21 Oct 2026 07:28:00 GMT"), None, CarrierError::RateLimited { retry_after: Some(Duration::from_secs(30)) }, false),
            (503, None, None, CarrierError::Overloaded { retry_after: Some(Duration::from_secs(30)) }, false),
            (503, Some("9"), None, CarrierError::Overloaded { retry_after: Some(Duration::from_secs(9)) }, false),
            (503, Some("0"), None, CarrierError::Overloaded { retry_after: Some(Duration::from_secs(1)) }, false),
            (503, Some("999999"), None, CarrierError::Overloaded { retry_after: Some(Duration::from_secs(3600)) }, false),
            (507, None, None, CarrierError::StorageFull { scope: StorageFullScope::Other, retry_after: None }, false),
            (507, Some("60"), Some("tag"), CarrierError::StorageFull { scope: StorageFullScope::Tag, retry_after: Some(Duration::from_secs(60)) }, false),
            (507, Some("0"), Some(" TAG "), CarrierError::StorageFull { scope: StorageFullScope::Tag, retry_after: Some(Duration::from_secs(1)) }, false),
            (507, Some("45"), Some("source"), CarrierError::StorageFull { scope: StorageFullScope::Other, retry_after: Some(Duration::from_secs(45)) }, false),
            (507, Some("999999"), Some("disk"), CarrierError::StorageFull { scope: StorageFullScope::Other, retry_after: Some(Duration::from_secs(3600)) }, false),
            (408, None, None, CarrierError::Timeout, true),
            (403, None, None, CarrierError::Rejected(403, "Forbidden".into()), false),
            (404, None, None, CarrierError::Rejected(404, "Not Found".into()), true),
            (405, None, None, CarrierError::Rejected(405, "Method Not Allowed".into()), true),
            (410, None, None, CarrierError::Rejected(410, "Gone".into()), true),
        ];
        for (code, retry, full, expected, trips_breaker) in status_cases {
            *reply.lock().unwrap() = Reply { code: *code, retry: *retry, full: *full, epoch: None, body: Vec::new() };
            let err = carrier.put(&keys.tag, &keys.write_sk, wire.clone()).await.unwrap_err();
            assert_eq!(err, *expected, "status {code} retry={retry:?} full={full:?}");
            assert_eq!(err.is_breaker_trip(), *trips_breaker);
            assert_eq!(err.is_tag_full(), matches!(expected, CarrierError::StorageFull { scope: StorageFullScope::Tag, .. }));
        }
        *reply.lock().unwrap() = Reply { code: 502, ..Default::default() };
        let err502 = carrier.put(&keys.tag, &keys.write_sk, wire.clone()).await.unwrap_err();
        assert!(matches!(err502, CarrierError::Transport(_)) && err502.is_breaker_trip());
        *reply.lock().unwrap() = Reply { code: 302, ..Default::default() };
        assert!(matches!(carrier.put(&keys.tag, &keys.write_sk, wire.clone()).await, Err(CarrierError::Protocol(_))));

        // Mismatched PUT sha256 fails closed.
        *reply.lock().unwrap() = Reply {
            code: 200,
            body: serde_json::to_vec(&sf::PutResponse { seq: 1, sha256: "00".repeat(32) }).unwrap(),
            ..Default::default()
        };
        assert!(matches!(carrier.put(&keys.tag, &keys.write_sk, wire.clone()).await, Err(CarrierError::Protocol(_))));

        // Watch caps timeout_ms, parses valid store_epoch, rejects bad epochs / unsolicited / stale heads.
        *reply.lock().unwrap() = Reply {
            code: 200,
            epoch: Some("0000000000000007"),
            body: br#"{"ready":[]}"#.to_vec(),
            ..Default::default()
        };
        let w = carrier.watch(&[(keys.tag, Cursor::empty())], Duration::from_secs(120)).await.unwrap();
        assert_eq!(*observed_timeout.lock().unwrap(), Some(sf::SF_WATCH_MAX_TIMEOUT_MS));
        assert_eq!(w.store_epoch.as_deref(), Some("0000000000000007"));
        for bad_epoch in ["bad epoch!", "000000000000000A", "deadbeef"] {
            *reply.lock().unwrap() = Reply { code: 200, epoch: Some(bad_epoch), body: br#"{"ready":[]}"#.to_vec(), ..Default::default() };
            assert!(matches!(carrier.watch(&[(keys.tag, Cursor::empty())], Duration::from_secs(1)).await, Err(CarrierError::Protocol(_))));
        }
        for bad_ready in [
            sf::WatchReady { tag: hex::encode(other.tag), head: 1 },
            sf::WatchReady { tag: hex::encode(keys.tag), head: 5 },
            sf::WatchReady { tag: hex::encode(keys.tag), head: 4 },
        ] {
            *reply.lock().unwrap() = Reply {
                code: 200,
                body: serde_json::to_vec(&sf::WatchResponse { ready: vec![bad_ready] }).unwrap(),
                ..Default::default()
            };
            assert!(matches!(carrier.watch(&[(keys.tag, Cursor::from_u64(5))], Duration::from_secs(1)).await, Err(CarrierError::Protocol(_))));
        }

        // Malformed / oversized / regressed / >i64::MAX / has_more-empty pull responses fail closed.
        let bad_pulls = [
            vec![0u8; sf::SF_PULL_MAX_BYTES + 1],
            sf::encode_pull_response(5, false, &[(5, wire.as_slice())]).unwrap(),
            sf::encode_pull_response(4, false, &[]).unwrap(),
            sf::encode_pull_response(8, false, &[(6, wire.as_slice())]).unwrap(),
            sf::encode_pull_response(u64::MAX, false, &[]).unwrap(),
            sf::encode_pull_response((i64::MAX as u64) + 1, false, &[]).unwrap(),
            sf::encode_pull_response(5, true, &[]).unwrap(),
        ];
        for body in bad_pulls {
            *reply.lock().unwrap() = Reply { code: 200, body, ..Default::default() };
            assert!(matches!(carrier.pull(&keys.tag, &Cursor::from_u64(5), 10).await, Err(CarrierError::Protocol(_))));
        }
        // Legitimate empty pull after TTL expiry advances next_cursor.
        *reply.lock().unwrap() = Reply {
            code: 200,
            body: sf::encode_pull_response(50, false, &[]).unwrap(),
            ..Default::default()
        };
        let ok_empty = carrier.pull(&keys.tag, &Cursor::from_u64(5), 10).await.unwrap();
        assert!(ok_empty.items.is_empty() && !ok_empty.has_more && ok_empty.next_cursor == Cursor::from_u64(50));
        server.abort();
    }

    #[tokio::test]
    async fn egress_public_only_blocks_localhost_and_proxied_reaches_local_proxy() {
        let (base_url, cert_pem, server) = start_tls_server(|_| async {
            Response::builder().status(200).body(Full::new(HyperBytes::new())).unwrap()
        })
        .await;
        let tls = build_tls_config(Some(cert_pem.as_bytes())).unwrap();
        let pub_c = build_http_client(tls.clone(), EgressPolicy::PublicOnly, None).unwrap();
        let err = pub_c.post(format!("{base_url}/sf/1/pull")).timeout(Duration::from_secs(2)).send().await.unwrap_err();
        assert!(!err.is_timeout(), "should fail at SafeDnsResolver: {err}");

        let proxy_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_l.local_addr().unwrap().port();
        let accepted = Arc::new(tokio::sync::Notify::new());
        let acc = accepted.clone();
        let proxy_task = tokio::spawn(async move {
            if proxy_l.accept().await.is_ok() { acc.notify_one(); }
        });
        let proxied = build_http_client(tls, EgressPolicy::PublicOnly, Some(&format!("http://127.0.0.1:{proxy_port}"))).unwrap();
        let _ = proxied.post("https://relay.letmeknow.dev/sf/1/pull").timeout(Duration::from_secs(2)).send().await;
        tokio::time::timeout(Duration::from_secs(2), accepted.notified()).await.unwrap();
        proxy_task.abort();
        server.abort();
    }

    struct StreamBody {
        steps: VecDeque<(Duration, HyperBytes)>,
        sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    }

    impl Body for StreamBody {
        type Data = HyperBytes;
        type Error = std::convert::Infallible;

        fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            if let Some(sleep) = self.sleep.as_mut() {
                match sleep.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => self.sleep = None,
                }
            }
            let Some((delay, chunk)) = self.steps.pop_front() else { return Poll::Ready(None) };
            if !delay.is_zero() {
                let mut timer = Box::pin(tokio::time::sleep(delay));
                if timer.as_mut().poll(cx).is_pending() {
                    self.steps.push_front((Duration::ZERO, chunk));
                    self.sleep = Some(timer);
                    return Poll::Pending;
                }
            }
            Poll::Ready(Some(Ok(Frame::data(chunk))))
        }
    }

    #[tokio::test]
    async fn streaming_body_caps_and_idle_vs_total_timeouts() {
        let small_wire = vec![0xCDu8; sf::SF_BUCKETS[0]];
        let small_page = Arc::new(sf::encode_pull_response(1, false, &[(1, small_wire.as_slice())]).unwrap());
        let mode = Arc::new(Mutex::new("put_over"));
        let (mode_s, page_s) = (mode.clone(), small_page.clone());
        let (base_url, cert_pem, server) = start_tls_server(move |_| {
            let (mode, page) = (mode_s.clone(), page_s.clone());
            async move {
                let cur = *mode.lock().unwrap();
                let mut status = 200u16;
                let mut steps = VecDeque::new();
                let push_chunked = |steps: &mut VecDeque<_>, mut rem: usize, step: usize, fill: u8| {
                    while rem > 0 {
                        let n = rem.min(step);
                        steps.push_back((Duration::ZERO, HyperBytes::from(vec![fill; n])));
                        rem -= n;
                    }
                };
                match cur {
                    "put_over" => push_chunked(&mut steps, PUT_RESP_MAX_BYTES + 1, 16 << 10, b'p'),
                    "pull_over" => push_chunked(&mut steps, sf::SF_PULL_MAX_BYTES + 1, 256 << 10, b'd'),
                    "watch_over" => push_chunked(&mut steps, WATCH_RESP_MAX_BYTES + 1, 32 << 10, b'w'),
                    "err_400" => {
                        status = 400;
                        push_chunked(&mut steps, 8192, 512, b'e');
                    }
                    "no_headers" => {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                        steps.push_back((Duration::ZERO, HyperBytes::copy_from_slice(&page)));
                    }
                    "stalled_body" => {
                        steps.push_back((Duration::ZERO, HyperBytes::copy_from_slice(&page[..8])));
                        steps.push_back((Duration::from_millis(400), HyperBytes::copy_from_slice(&page[8..])));
                    }
                    "exceed_total" => {
                        for b in page.iter().take(8) {
                            steps.push_back((Duration::from_millis(45), HyperBytes::copy_from_slice(&[*b])));
                        }
                    }
                    _ => {}
                }
                Response::builder()
                    .status(status)
                    .header(sf::HEADER_STORE_EPOCH, "0123456789abcdef")
                    .body(StreamBody { steps, sleep: None })
                    .unwrap()
            }
        })
        .await;

        let carrier = loopback_carrier(&base_url, cert_pem);
        let keys = sf::CarrierKeys::from_ikm(&[0x55; 32]);
        let wire = vec![0u8; sf::SF_BUCKETS[0]];

        // Chunked oversized bodies (no Content-Length) hit streaming cap on PUT/PULL/WATCH.
        *mode.lock().unwrap() = "put_over";
        assert!(matches!(carrier.put(&keys.tag, &keys.write_sk, wire.clone()).await, Err(CarrierError::Protocol(m)) if m.contains("response body exceeded limit")));
        *mode.lock().unwrap() = "pull_over";
        assert!(matches!(carrier.pull(&keys.tag, &Cursor::empty(), 10).await, Err(CarrierError::Protocol(m)) if m.contains("response body exceeded limit")));
        *mode.lock().unwrap() = "watch_over";
        assert!(matches!(carrier.watch(&[(keys.tag, Cursor::empty())], Duration::from_secs(1)).await, Err(CarrierError::Protocol(m)) if m.contains("response body exceeded limit")));
        *mode.lock().unwrap() = "err_400";
        assert_eq!(carrier.put(&keys.tag, &keys.write_sk, wire).await.unwrap_err(), CarrierError::Rejected(400, "Bad Request".into()));

        // Fast HTTPS pull timeouts: stalled headers, stalled body, and total timeout exceeded.
        *mode.lock().unwrap() = "no_headers";
        let c_hdr = carrier.clone().with_timeouts(PUT_TIMEOUT, Duration::from_secs(5), WATCH_EXTRA).with_pull_idle_timeout(Duration::from_millis(120));
        assert_eq!(c_hdr.pull(&keys.tag, &Cursor::empty(), 10).await.unwrap_err(), CarrierError::Timeout);

        *mode.lock().unwrap() = "stalled_body";
        let c_body = carrier.clone().with_timeouts(PUT_TIMEOUT, Duration::from_secs(5), WATCH_EXTRA).with_pull_idle_timeout(Duration::from_millis(120));
        assert_eq!(c_body.pull(&keys.tag, &Cursor::empty(), 10).await.unwrap_err(), CarrierError::Timeout);

        *mode.lock().unwrap() = "exceed_total";
        let c_tot = carrier.with_timeouts(PUT_TIMEOUT, Duration::from_millis(180), WATCH_EXTRA).with_pull_idle_timeout(Duration::from_millis(120));
        assert_eq!(c_tot.pull(&keys.tag, &Cursor::empty(), 10).await.unwrap_err(), CarrierError::Timeout);
        server.abort();
    }

    struct ScriptedChunks(VecDeque<(Duration, Vec<u8>)>);

    impl ChunkSource for ScriptedChunks {
        async fn next_chunk(&mut self) -> Result<Option<impl AsRef<[u8]>>, CarrierError> {
            let Some((delay, bytes)) = self.0.pop_front() else { return Ok(None) };
            if !delay.is_zero() { tokio::time::sleep(delay).await; }
            Ok(Some(bytes))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn read_chunks_bounded_empty_chunks_do_not_reset_idle_deadline() {
        let mut empty_stream = ScriptedChunks(VecDeque::from([
            (Duration::ZERO, b"head".to_vec()),
            (Duration::from_millis(40), Vec::new()),
            (Duration::from_millis(40), Vec::new()),
            (Duration::from_millis(40), Vec::new()),
            (Duration::from_millis(40), b"tail".to_vec()),
        ]));
        assert_eq!(
            read_chunks_bounded(&mut empty_stream, 1024, Some(Duration::from_millis(100))).await.unwrap_err(),
            CarrierError::Timeout
        );

        let mut progress = ScriptedChunks(VecDeque::from([
            (Duration::from_millis(60), b"aa".to_vec()),
            (Duration::from_millis(60), b"bb".to_vec()),
            (Duration::from_millis(60), b"cc".to_vec()),
            (Duration::from_millis(60), b"dd".to_vec()),
        ]));
        assert_eq!(
            read_chunks_bounded(&mut progress, 1024, Some(Duration::from_millis(100))).await.unwrap(),
            b"aabbccdd"
        );

        let mut over = ScriptedChunks(VecDeque::from([
            (Duration::ZERO, vec![1u8; 8]),
            (Duration::ZERO, vec![2u8; 8]),
        ]));
        assert!(matches!(
            read_chunks_bounded(&mut over, 10, Some(Duration::from_millis(100))).await,
            Err(CarrierError::Protocol(_))
        ));
    }
}
