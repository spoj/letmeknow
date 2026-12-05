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
const ERR_BODY_MAX_BYTES: usize = 1024;
const ERR_BODY_TIMEOUT: Duration = Duration::from_secs(2);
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
            let err_body = read_error_snippet(&mut resp).await;
            return Err(map_status_error(status, resp.headers(), &err_body));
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
            let err_body = read_error_snippet(&mut resp).await;
            return Err(map_status_error(status, resp.headers(), &err_body));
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
            let err_body = read_error_snippet(&mut resp).await;
            return Err(map_status_error(status, resp.headers(), &err_body));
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

async fn read_error_snippet(resp: &mut reqwest::Response) -> Vec<u8> {
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(ERR_BODY_TIMEOUT, async {
        while let Ok(Some(chunk)) = resp.chunk().await {
            let remaining = ERR_BODY_MAX_BYTES.saturating_sub(buf.len());
            if remaining == 0 {
                break;
            }
            let take = chunk.len().min(remaining);
            buf.extend_from_slice(&chunk[..take]);
            if buf.len() >= ERR_BODY_MAX_BYTES {
                break;
            }
        }
    })
    .await;
    buf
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

fn parse_retry_after(headers: &HeaderMap) -> Duration {
    parse_retry_after_opt(headers).unwrap_or(DEFAULT_RETRY_AFTER)
}

fn parse_storage_full_scope(headers: &HeaderMap) -> StorageFullScope {
    match headers
        .get(sf::HEADER_FULL)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    {
        Some(v) if v.eq_ignore_ascii_case("tag") => StorageFullScope::Tag,
        _ => StorageFullScope::Other,
    }
}

fn map_status_error(status: StatusCode, headers: &HeaderMap, body: &[u8]) -> CarrierError {
    match status.as_u16() {
        429 => CarrierError::RateLimited { retry_after: Some(parse_retry_after(headers)) },
        503 => CarrierError::Overloaded { retry_after: Some(parse_retry_after(headers)) },
        507 => CarrierError::StorageFull {
            scope: parse_storage_full_scope(headers),
            retry_after: parse_retry_after_opt(headers),
        },
        408 => CarrierError::Timeout,
        500..=599 => CarrierError::Transport(format!("HTTP {}", status.as_u16())),
        300..=399 => {
            CarrierError::Protocol(format!("unexpected HTTP {} redirect", status.as_u16()))
        }
        400..=499 => {
            let detail = std::str::from_utf8(body)
                .ok()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| status.canonical_reason().unwrap_or("client error").to_owned());
            CarrierError::Rejected(status.as_u16(), detail)
        }
        code => CarrierError::Protocol(format!("unexpected HTTP status {code}")),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use bytes::Bytes as HyperBytes;
    use http_body_util::{BodyExt, Full};
    use hyper::{Request, Response, body::Incoming, service::service_fn};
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

    type Handler = Arc<
        dyn Fn(
                Request<HyperBytes>,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Response<Full<HyperBytes>>> + Send>,
            > + Send
            + Sync,
    >;

    async fn start_tls_server(handler: Handler) -> (String, String, tokio::task::JoinHandle<()>) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_pem = cert.cert.pem();
        let cert_der = cert.cert.der().clone();
        let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());

        let mut server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
        server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let handler = handler.clone();
                tokio::spawn(async move {
                    let Ok(tls_stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let io = TokioIo::new(tls_stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let handler = handler.clone();
                        async move {
                            let (parts, body) = req.into_parts();
                            let bytes = body
                                .collect()
                                .await
                                .map(|c| c.to_bytes())
                                .unwrap_or_default();
                            let full_req = Request::from_parts(parts, bytes);
                            Ok::<_, std::convert::Infallible>(handler(full_req).await)
                        }
                    });
                    let _ = AutoBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });
        (format!("https://localhost:{port}"), cert_pem, handle)
    }

    fn make_mock_handler(mem: MemoryCarrier, seen_versions: Arc<Mutex<Vec<hyper::Version>>>) -> Handler {
        Arc::new(move |req: Request<HyperBytes>| {
            let mem = mem.clone();
            let seen_versions = seen_versions.clone();
            Box::pin(async move {
                seen_versions.lock().unwrap().push(req.version());
                let path = req.uri().path().to_owned();
                match path.as_str() {
                    "/sf/1/put" => {
                        let tag_hex = req
                            .headers()
                            .get(sf::HEADER_TAG)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default();
                        let pk_hex = req
                            .headers()
                            .get(sf::HEADER_PK)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default();
                        let sig_hex = req
                            .headers()
                            .get(sf::HEADER_SIG)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default();
                        let tag: [u8; 32] = hex::decode(tag_hex).unwrap().try_into().unwrap();
                        let pk: [u8; 32] = hex::decode(pk_hex).unwrap().try_into().unwrap();
                        let sig: [u8; 64] = hex::decode(sig_hex).unwrap().try_into().unwrap();
                        let body = req.into_body().to_vec();
                        let sha: [u8; 32] = Sha256::digest(&body).into();
                        if !sf::verify_put(&pk, &tag, &sha, &sig) {
                            return Response::builder()
                                .status(403)
                                .body(Full::new(HyperBytes::from_static(b"bad sig")))
                                .unwrap();
                        }
                        let (seq, epoch) = mem.insert_raw_for_test(&tag, body);
                        let resp_json = serde_json::to_vec(&sf::PutResponse {
                            seq,
                            sha256: hex::encode(sha),
                        })
                        .unwrap();
                        Response::builder()
                            .status(200)
                            .header(sf::HEADER_STORE_EPOCH, epoch)
                            .body(Full::new(HyperBytes::from(resp_json)))
                            .unwrap()
                    }
                    "/sf/1/pull" => {
                        let parsed: sf::PullRequest = serde_json::from_slice(req.body()).unwrap();
                        let tag: [u8; 32] = hex::decode(&parsed.tag).unwrap().try_into().unwrap();
                        let page = mem
                            .pull(&tag, &Cursor::from_u64(parsed.after), parsed.limit as usize)
                            .await
                            .unwrap();
                        let raw_items: Vec<(u64, &[u8])> = page
                            .items
                            .iter()
                            .map(|it| (it.cursor.as_u64().unwrap(), it.wire.as_slice()))
                            .collect();
                        let encoded = sf::encode_pull_response(
                            page.next_cursor.as_u64().unwrap(),
                            page.has_more,
                            &raw_items,
                        )
                        .unwrap();
                        Response::builder()
                            .status(200)
                            .header(sf::HEADER_STORE_EPOCH, page.store_epoch.unwrap())
                            .body(Full::new(HyperBytes::from(encoded)))
                            .unwrap()
                    }
                    "/sf/1/watch" => {
                        let parsed: sf::WatchRequest = serde_json::from_slice(req.body()).unwrap();
                        let mut tags = Vec::new();
                        for wt in parsed.tags {
                            let tag: [u8; 32] = hex::decode(&wt.tag).unwrap().try_into().unwrap();
                            tags.push((tag, Cursor::from_u64(wt.after)));
                        }
                        let res = mem
                            .watch(&tags, Duration::from_millis(parsed.timeout_ms))
                            .await
                            .unwrap();
                        let ready = res
                            .ready
                            .into_iter()
                            .map(|(tag, cursor)| sf::WatchReady {
                                tag: hex::encode(tag),
                                head: cursor.as_u64().unwrap(),
                            })
                            .collect();
                        let body = serde_json::to_vec(&sf::WatchResponse { ready }).unwrap();
                        Response::builder()
                            .status(200)
                            .header(sf::HEADER_STORE_EPOCH, res.store_epoch.unwrap())
                            .body(Full::new(HyperBytes::from(body)))
                            .unwrap()
                    }
                    _ => Response::builder()
                        .status(404)
                        .body(Full::new(HyperBytes::from_static(b"not found")))
                        .unwrap(),
                }
            })
        })
    }

    #[tokio::test]
    async fn http_mailbox_round_trip_over_h2_tls() {
        let mem = MemoryCarrier::new();
        let versions = Arc::new(Mutex::new(Vec::new()));
        let (base_url, cert_pem, server) =
            start_tls_server(make_mock_handler(mem.clone(), versions.clone())).await;

        // PublicOnly rejects https://localhost:<port>.
        let tls = build_tls_config(Some(cert_pem.as_bytes())).unwrap();
        let client = build_http_client(tls, EgressPolicy::AllowLoopback, None).unwrap();
        assert!(HttpMailboxCarrier::new(client.clone(), &base_url, EgressPolicy::PublicOnly).is_err());

        let carrier = HttpMailboxCarrier::new(client, &base_url, EgressPolicy::AllowLoopback).unwrap();
        assert_eq!(carrier.base_url(), base_url);
        let dbg = format!("{carrier:?}");
        assert!(dbg.contains("HttpMailboxCarrier"));

        let keys = sf::CarrierKeys::from_ikm(&[0x42; 32]);
        let wire1 = sf::seal_v1(
            &keys.tag,
            &keys.outer_aead_key,
            &keys.nonce_key,
            sf::SF_KIND_HELD_INLINE,
            b"hello over h2",
        )
        .unwrap();
        let wire2 = sf::seal_v1(
            &keys.tag,
            &keys.outer_aead_key,
            &keys.nonce_key,
            sf::SF_KIND_INTRO,
            b"intro",
        )
        .unwrap();

        let (pre_pk, pre_sig) = sf::put_signature_bytes(&keys.write_sk, &keys.tag, &wire1);
        let epoch1 = carrier.put_signed(&keys.tag, &pre_pk, &pre_sig, wire1.clone()).await.unwrap();
        assert_eq!(epoch1.as_deref(), Some(mem.store_epoch().as_str()));

        // Invalid precomputed signature is rejected by the server with 403.
        let mut bad_sig = pre_sig;
        bad_sig[0] ^= 1;
        assert!(matches!(
            carrier.put_signed(&keys.tag, &pre_pk, &bad_sig, wire1.clone()).await,
            Err(CarrierError::Rejected(403, _))
        ));

        // Start a watch on cursor 1, then upload wire2 concurrently to verify live wakeup.
        let carrier_w = carrier.clone();
        let tag_w = keys.tag;
        let watch_task = tokio::spawn(async move {
            carrier_w
                .watch(&[(tag_w, Cursor::from_u64(1))], Duration::from_secs(5))
                .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        carrier.put(&keys.tag, &keys.write_sk, wire2.clone()).await.unwrap();

        let watch_res = watch_task.await.unwrap().unwrap();
        assert_eq!(watch_res.ready, vec![(keys.tag, Cursor::from_u64(2))]);
        assert_eq!(watch_res.store_epoch, epoch1);

        // Pull page 1 (limit 1) then page 2.
        let p1 = carrier.pull(&keys.tag, &Cursor::empty(), 1).await.unwrap();
        assert!(p1.has_more);
        assert_eq!(p1.items.len(), 1);
        assert_eq!(p1.items[0].wire, wire1);
        assert_eq!(p1.next_cursor, Cursor::from_u64(1));

        let p2 = carrier.pull(&keys.tag, &p1.next_cursor, 10).await.unwrap();
        assert!(!p2.has_more);
        assert_eq!(p2.items.len(), 1);
        assert_eq!(p2.items[0].wire, wire2);
        assert_eq!(p2.next_cursor, Cursor::from_u64(2));

        // Verify HTTP/2 was negotiated via ALPN!
        assert!(
            versions.lock().unwrap().iter().all(|v| *v == hyper::Version::HTTP_2),
            "expected HTTP/2 over ALPN, got {:?}",
            *versions.lock().unwrap()
        );

        server.abort();
    }

    #[tokio::test]
    async fn http_mailbox_maps_status_codes_and_rejects_bad_inputs() {
        let status_to_return = Arc::new(Mutex::new((
            200u16,
            Option::<String>::None,
            Option::<String>::None,
            Vec::<u8>::new(),
        )));
        let st_clone = status_to_return.clone();
        let handler: Handler = Arc::new(move |_req: Request<HyperBytes>| {
            let st_clone = st_clone.clone();
            Box::pin(async move {
                let (code, retry, full_scope, body) = st_clone.lock().unwrap().clone();
                let mut builder = Response::builder().status(code);
                if let Some(ra) = retry {
                    builder = builder.header("retry-after", ra);
                }
                if let Some(full) = full_scope {
                    builder = builder.header(sf::HEADER_FULL, full);
                }
                if code == 302 {
                    builder = builder.header("location", "https://169.254.169.254/");
                }
                builder.body(Full::new(HyperBytes::from(body))).unwrap()
            })
        });

        let (base_url, cert_pem, server) = start_tls_server(handler).await;
        let tls = build_tls_config(Some(cert_pem.as_bytes())).unwrap();
        let client = build_http_client(tls, EgressPolicy::AllowLoopback, None).unwrap();
        let carrier = HttpMailboxCarrier::new(client, &base_url, EgressPolicy::AllowLoopback).unwrap();

        let keys = sf::CarrierKeys::from_ikm(&[0x09; 32]);
        let wire = sf::seal_v1(&keys.tag, &keys.outer_aead_key, &keys.nonce_key, 1, b"x").unwrap();

        // Client-side validation: non-bucket size and mismatched signing key.
        assert!(matches!(
            carrier.put(&keys.tag, &keys.write_sk, vec![0u8; 100]).await,
            Err(CarrierError::Protocol(_))
        ));
        let other = sf::CarrierKeys::from_ikm(&[0x10; 32]);
        assert!(matches!(
            carrier.put(&keys.tag, &other.write_sk, wire.clone()).await,
            Err(CarrierError::Protocol(_))
        ));
        assert!(matches!(
            carrier.pull(&keys.tag, &Cursor::empty(), 0).await,
            Err(CarrierError::Protocol(_))
        ));
        assert!(matches!(
            carrier.watch(&[], Duration::from_secs(1)).await,
            Err(CarrierError::Protocol(_))
        ));
        assert!(matches!(
            carrier
                .watch(&[(keys.tag, Cursor::empty()), (keys.tag, Cursor::empty())], Duration::from_secs(1))
                .await,
            Err(CarrierError::Protocol(_))
        ));

        // 429 with Retry-After
        *status_to_return.lock().unwrap() = (429, Some("17".into()), None, b"slow down".to_vec());
        let err = carrier.put(&keys.tag, &keys.write_sk, wire.clone()).await.unwrap_err();
        assert_eq!(err, CarrierError::RateLimited { retry_after: Some(Duration::from_secs(17)) });
        assert!(!err.is_breaker_trip());

        // 503 -> Overloaded (does NOT trip breaker; parses Retry-After with default fallback)
        *status_to_return.lock().unwrap() = (503, None, None, b"busy".to_vec());
        let err = carrier.put(&keys.tag, &keys.write_sk, wire.clone()).await.unwrap_err();
        assert_eq!(err, CarrierError::Overloaded { retry_after: Some(Duration::from_secs(30)) });
        assert!(!err.is_breaker_trip());
        assert_eq!(err.retry_after(), Some(Duration::from_secs(30)));

        *status_to_return.lock().unwrap() = (503, Some("9".into()), None, b"busy".to_vec());
        let err = carrier.put(&keys.tag, &keys.write_sk, wire.clone()).await.unwrap_err();
        assert_eq!(err, CarrierError::Overloaded { retry_after: Some(Duration::from_secs(9)) });
        assert!(!err.is_breaker_trip());
        assert_eq!(err.retry_after(), Some(Duration::from_secs(9)));

        *status_to_return.lock().unwrap() = (503, Some("0".into()), None, b"busy".to_vec());
        let err = carrier.put(&keys.tag, &keys.write_sk, wire.clone()).await.unwrap_err();
        assert_eq!(err, CarrierError::Overloaded { retry_after: Some(Duration::from_secs(1)) });
        assert!(!err.is_breaker_trip());

        *status_to_return.lock().unwrap() = (503, Some("999999".into()), None, b"busy".to_vec());
        let err = carrier.put(&keys.tag, &keys.write_sk, wire.clone()).await.unwrap_err();
        assert_eq!(err, CarrierError::Overloaded { retry_after: Some(Duration::from_secs(3600)) });
        assert!(!err.is_breaker_trip());

        // 507 -> StorageFull (Opus N2: parses X-Lmk-Full + Retry-After, NEVER trips breaker)
        *status_to_return.lock().unwrap() = (507, None, None, b"full".to_vec());
        let err = carrier.put(&keys.tag, &keys.write_sk, wire.clone()).await.unwrap_err();
        assert_eq!(err, CarrierError::StorageFull { scope: StorageFullScope::Other, retry_after: None });
        assert!(!err.is_breaker_trip());
        assert!(!err.is_tag_full());

        *status_to_return.lock().unwrap() = (507, Some("60".into()), Some("tag".into()), b"full".to_vec());
        let err = carrier.put(&keys.tag, &keys.write_sk, wire.clone()).await.unwrap_err();
        assert_eq!(
            err,
            CarrierError::StorageFull { scope: StorageFullScope::Tag, retry_after: Some(Duration::from_secs(60)) }
        );
        assert!(!err.is_breaker_trip());
        assert!(err.is_tag_full());
        assert_eq!(err.retry_after(), Some(Duration::from_secs(60)));

        *status_to_return.lock().unwrap() = (507, Some("0".into()), Some(" TAG ".into()), b"full".to_vec());
        let err = carrier.put(&keys.tag, &keys.write_sk, wire.clone()).await.unwrap_err();
        assert_eq!(
            err,
            CarrierError::StorageFull { scope: StorageFullScope::Tag, retry_after: Some(Duration::from_secs(1)) }
        );
        assert!(!err.is_breaker_trip());

        *status_to_return.lock().unwrap() = (507, Some("45".into()), Some("source".into()), b"full".to_vec());
        let err = carrier.put(&keys.tag, &keys.write_sk, wire.clone()).await.unwrap_err();
        assert_eq!(
            err,
            CarrierError::StorageFull { scope: StorageFullScope::Other, retry_after: Some(Duration::from_secs(45)) }
        );
        assert!(!err.is_breaker_trip());
        assert!(!err.is_tag_full());

        *status_to_return.lock().unwrap() = (507, Some("999999".into()), Some("disk".into()), b"full".to_vec());
        let err = carrier.put(&keys.tag, &keys.write_sk, wire.clone()).await.unwrap_err();
        assert_eq!(
            err,
            CarrierError::StorageFull { scope: StorageFullScope::Other, retry_after: Some(Duration::from_secs(3600)) }
        );
        assert!(!err.is_breaker_trip());

        // 408 -> Timeout
        *status_to_return.lock().unwrap() = (408, None, None, b"".to_vec());
        let err = carrier.put(&keys.tag, &keys.write_sk, wire.clone()).await.unwrap_err();
        assert_eq!(err, CarrierError::Timeout);

        // 502 -> Transport
        *status_to_return.lock().unwrap() = (502, None, None, b"".to_vec());
        let err = carrier.put(&keys.tag, &keys.write_sk, wire.clone()).await.unwrap_err();
        assert!(matches!(err, CarrierError::Transport(_)));
        assert!(err.is_breaker_trip());

        // 403 -> Rejected (does NOT trip breaker)
        *status_to_return.lock().unwrap() = (403, None, None, b"forbidden".to_vec());
        let err = carrier.put(&keys.tag, &keys.write_sk, wire.clone()).await.unwrap_err();
        assert_eq!(err, CarrierError::Rejected(403, "forbidden".into()));
        assert!(!err.is_breaker_trip());

        // 404 / 405 / 410 -> Rejected (endpoint dead; DOES trip breaker per F13)
        for code in [404u16, 405, 410] {
            *status_to_return.lock().unwrap() = (code, None, None, b"gone".to_vec());
            let err = carrier.put(&keys.tag, &keys.write_sk, wire.clone()).await.unwrap_err();
            assert_eq!(err, CarrierError::Rejected(code, "gone".into()));
            assert!(err.is_breaker_trip(), "expected HTTP {code} to trip breaker");
        }

        // 302 redirect is NOT followed (redirect::Policy::none()) and yields Protocol error.
        *status_to_return.lock().unwrap() = (302, None, None, b"".to_vec());
        let err = carrier.put(&keys.tag, &keys.write_sk, wire.clone()).await.unwrap_err();
        assert!(matches!(err, CarrierError::Protocol(_)));

        // 200 with mismatched sha256 fails closed.
        let bad_put = serde_json::to_vec(&sf::PutResponse {
            seq: 1,
            sha256: "00".repeat(32),
        })
        .unwrap();
        *status_to_return.lock().unwrap() = (200, None, None, bad_put);
        let err = carrier.put(&keys.tag, &keys.write_sk, wire).await.unwrap_err();
        assert!(matches!(err, CarrierError::Protocol(_)));

        // 200 watch response with unsolicited tag fails closed.
        let unsolicited = serde_json::to_vec(&sf::WatchResponse {
            ready: vec![sf::WatchReady { tag: hex::encode(other.tag), head: 1 }],
        })
        .unwrap();
        *status_to_return.lock().unwrap() = (200, None, None, unsolicited);
        let err = carrier
            .watch(&[(keys.tag, Cursor::empty())], Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(matches!(err, CarrierError::Protocol(_)));

        // 200 watch response with head <= after (both equal and strictly less) fails closed.
        let stale_eq = serde_json::to_vec(&sf::WatchResponse {
            ready: vec![sf::WatchReady { tag: hex::encode(keys.tag), head: 5 }],
        })
        .unwrap();
        *status_to_return.lock().unwrap() = (200, None, None, stale_eq);
        let err = carrier
            .watch(&[(keys.tag, Cursor::from_u64(5))], Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(matches!(err, CarrierError::Protocol(_)));

        let stale_lt = serde_json::to_vec(&sf::WatchResponse {
            ready: vec![sf::WatchReady { tag: hex::encode(keys.tag), head: 4 }],
        })
        .unwrap();
        *status_to_return.lock().unwrap() = (200, None, None, stale_lt);
        let err = carrier
            .watch(&[(keys.tag, Cursor::from_u64(5))], Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(matches!(err, CarrierError::Protocol(_)));

        server.abort();
    }

    #[tokio::test]
    async fn http_mailbox_enforces_per_request_timeout() {
        let handler: Handler = Arc::new(|_req: Request<HyperBytes>| {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Response::builder()
                    .status(200)
                    .body(Full::new(HyperBytes::new()))
                    .unwrap()
            })
        });

        let (base_url, cert_pem, server) = start_tls_server(handler).await;
        let tls = build_tls_config(Some(cert_pem.as_bytes())).unwrap();
        let client = build_http_client(tls, EgressPolicy::AllowLoopback, None).unwrap();
        let carrier = HttpMailboxCarrier::new(client, &base_url, EgressPolicy::AllowLoopback)
            .unwrap()
            .with_timeouts(
                Duration::from_millis(100),
                Duration::from_millis(100),
                Duration::from_millis(100),
            );

        let keys = sf::CarrierKeys::from_ikm(&[0x33; 32]);
        let err = carrier.pull(&keys.tag, &Cursor::empty(), 10).await.unwrap_err();
        assert_eq!(err, CarrierError::Timeout);
        server.abort();
    }

    #[tokio::test]
    async fn public_only_client_blocks_localhost_at_dns_layer_and_proxied_client_reaches_local_proxy() {
        let handler: Handler = Arc::new(|_req: Request<HyperBytes>| {
            Box::pin(async move {
                Response::builder()
                    .status(200)
                    .body(Full::new(HyperBytes::new()))
                    .unwrap()
            })
        });
        let (base_url, cert_pem, server) = start_tls_server(handler).await;

        // PublicOnly direct client MUST fail at SafeDnsResolver when connecting to localhost.
        let tls = build_tls_config(Some(cert_pem.as_bytes())).unwrap();
        let public_client = build_http_client(tls.clone(), EgressPolicy::PublicOnly, None).unwrap();
        let err = public_client
            .post(format!("{base_url}/sf/1/pull"))
            .timeout(Duration::from_secs(2))
            .send()
            .await
            .unwrap_err();
        assert!(!err.is_timeout(), "should fail immediately at SafeDnsResolver, not time out: {err}");

        // Proxied PublicOnly client omits SafeDnsResolver so a local proxy on 127.0.0.1 is reachable.
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let proxy_accepted = Arc::new(tokio::sync::Notify::new());
        let accepted_clone = proxy_accepted.clone();
        let proxy_task = tokio::spawn(async move {
            if let Ok((_stream, _)) = proxy_listener.accept().await {
                accepted_clone.notify_one();
            }
        });

        let proxy_url = format!("http://127.0.0.1:{proxy_port}");
        let proxied_client =
            build_http_client(tls, EgressPolicy::PublicOnly, Some(&proxy_url)).unwrap();
        let _ = proxied_client
            .post("https://relay.letmeknow.dev/sf/1/pull")
            .timeout(Duration::from_secs(2))
            .send()
            .await;
        tokio::time::timeout(Duration::from_secs(2), proxy_accepted.notified())
            .await
            .expect("proxied PublicOnly client should have connected to local 127.0.0.1 proxy");

        proxy_task.abort();
        server.abort();
    }

    #[tokio::test]
    async fn http_mailbox_enforces_watch_limits_caps_timeout_and_bounds_pull_body() {
        let observed_timeout_ms = Arc::new(Mutex::new(None::<u64>));
        let obs_clone = observed_timeout_ms.clone();
        let mode = Arc::new(Mutex::new("watch_ok"));
        let mode_clone = mode.clone();
        let handler: Handler = Arc::new(move |req: Request<HyperBytes>| {
            let obs_clone = obs_clone.clone();
            let mode_clone = mode_clone.clone();
            Box::pin(async move {
                match *mode_clone.lock().unwrap() {
                    "watch_ok" => {
                        let parsed: sf::WatchRequest = serde_json::from_slice(req.body()).unwrap();
                        *obs_clone.lock().unwrap() = Some(parsed.timeout_ms);
                        let body = serde_json::to_vec(&sf::WatchResponse { ready: vec![] }).unwrap();
                        Response::builder()
                            .status(200)
                            .header(sf::HEADER_STORE_EPOCH, "0000000000000007")
                            .body(Full::new(HyperBytes::from(body)))
                            .unwrap()
                    }
                    "bad_epoch" => Response::builder()
                        .status(200)
                        .header(sf::HEADER_STORE_EPOCH, "bad epoch!")
                        .body(Full::new(HyperBytes::from_static(b"{\"ready\":[]}")))
                        .unwrap(),
                    "bad_epoch_upper" => Response::builder()
                        .status(200)
                        .header(sf::HEADER_STORE_EPOCH, "000000000000000A")
                        .body(Full::new(HyperBytes::from_static(b"{\"ready\":[]}")))
                        .unwrap(),
                    "bad_epoch_short" => Response::builder()
                        .status(200)
                        .header(sf::HEADER_STORE_EPOCH, "deadbeef")
                        .body(Full::new(HyperBytes::from_static(b"{\"ready\":[]}")))
                        .unwrap(),
                    "oversized_pull" => Response::builder()
                        .status(200)
                        .body(Full::new(HyperBytes::from(vec![0u8; sf::SF_PULL_MAX_BYTES + 1])))
                        .unwrap(),
                    "bad_seq_pull" => {
                        let wire = vec![0u8; sf::SF_BUCKETS[0]];
                        let body = sf::encode_pull_response(5, false, &[(5, &wire)]).unwrap();
                        Response::builder()
                            .status(200)
                            .body(Full::new(HyperBytes::from(body)))
                            .unwrap()
                    }
                    "regressed_empty_pull" => {
                        let body = sf::encode_pull_response(4, false, &[]).unwrap();
                        Response::builder()
                            .status(200)
                            .body(Full::new(HyperBytes::from(body)))
                            .unwrap()
                    }
                    "mismatched_next_seq_pull" => {
                        let wire = vec![0u8; sf::SF_BUCKETS[0]];
                        let body = sf::encode_pull_response(8, false, &[(6, &wire)]).unwrap();
                        Response::builder()
                            .status(200)
                            .body(Full::new(HyperBytes::from(body)))
                            .unwrap()
                    }
                    "u64_max_empty_pull" => {
                        let body = sf::encode_pull_response(u64::MAX, false, &[]).unwrap();
                        Response::builder()
                            .status(200)
                            .body(Full::new(HyperBytes::from(body)))
                            .unwrap()
                    }
                    "over_i64_max_empty_pull" => {
                        let body = sf::encode_pull_response((i64::MAX as u64) + 1, false, &[]).unwrap();
                        Response::builder()
                            .status(200)
                            .body(Full::new(HyperBytes::from(body)))
                            .unwrap()
                    }
                    "has_more_empty_pull" => {
                        let body = sf::encode_pull_response(5, true, &[]).unwrap();
                        Response::builder()
                            .status(200)
                            .body(Full::new(HyperBytes::from(body)))
                            .unwrap()
                    }
                    "expired_tag_empty_pull" => {
                        let body = sf::encode_pull_response(50, false, &[]).unwrap();
                        Response::builder()
                            .status(200)
                            .body(Full::new(HyperBytes::from(body)))
                            .unwrap()
                    }
                    "rate_limit_huge" => Response::builder()
                        .status(429)
                        .header("retry-after", "999999999999999")
                        .body(Full::new(HyperBytes::new()))
                        .unwrap(),
                    "rate_limit_zero" => Response::builder()
                        .status(429)
                        .header("retry-after", "0")
                        .body(Full::new(HyperBytes::new()))
                        .unwrap(),
                    "rate_limit_missing" => Response::builder()
                        .status(429)
                        .body(Full::new(HyperBytes::new()))
                        .unwrap(),
                    _ => Response::builder()
                        .status(429)
                        .header("retry-after", "Wed, 21 Oct 2026 07:28:00 GMT")
                        .body(Full::new(HyperBytes::new()))
                        .unwrap(),
                }
            })
        });

        let (base_url, cert_pem, server) = start_tls_server(handler).await;
        let tls = build_tls_config(Some(cert_pem.as_bytes())).unwrap();
        let transport = HttpTransport::new(tls, EgressPolicy::AllowLoopback, None).unwrap();
        let carrier = HttpMailboxCarrier::from_transport(&transport, &base_url).unwrap();

        // Watch rejects > SF_WATCH_MAX_TAGS.
        let too_many: Vec<([u8; 32], Cursor)> = (0..=sf::SF_WATCH_MAX_TAGS)
            .map(|i| {
                let mut t = [0u8; 32];
                t[0] = i as u8;
                (t, Cursor::empty())
            })
            .collect();
        assert!(matches!(
            carrier.watch(&too_many, Duration::from_secs(1)).await,
            Err(CarrierError::Protocol(_))
        ));

        // Watch caps timeout_ms at SF_WATCH_MAX_TIMEOUT_MS (25_000 ms).
        let tag = [0x44; 32];
        let res = carrier
            .watch(&[(tag, Cursor::empty())], Duration::from_secs(120))
            .await
            .unwrap();
        assert_eq!(*observed_timeout_ms.lock().unwrap(), Some(sf::SF_WATCH_MAX_TIMEOUT_MS));
        assert_eq!(res.store_epoch.as_deref(), Some("0000000000000007"));

        // Malformed / non-16-lowercase-hex X-Lmk-Store-Epoch rejected as Protocol error.
        for bad_mode in ["bad_epoch", "bad_epoch_upper", "bad_epoch_short"] {
            *mode.lock().unwrap() = bad_mode;
            assert!(
                matches!(
                    carrier.watch(&[(tag, Cursor::empty())], Duration::from_secs(1)).await,
                    Err(CarrierError::Protocol(_))
                ),
                "expected rejection for {bad_mode}"
            );
        }

        // Oversized pull response body rejected fail-closed.
        *mode.lock().unwrap() = "oversized_pull";
        assert!(matches!(
            carrier.pull(&tag, &Cursor::empty(), 10).await,
            Err(CarrierError::Protocol(_))
        ));

        // Pull response returning seq <= requested cursor rejected fail-closed.
        *mode.lock().unwrap() = "bad_seq_pull";
        assert!(matches!(
            carrier.pull(&tag, &Cursor::from_u64(5), 10).await,
            Err(CarrierError::Protocol(_))
        ));

        // Empty pull response whose next_seq regressed below requested cursor rejected fail-closed.
        *mode.lock().unwrap() = "regressed_empty_pull";
        assert!(matches!(
            carrier.pull(&tag, &Cursor::from_u64(10), 10).await,
            Err(CarrierError::Protocol(_))
        ));

        // Non-empty pull response whose next_seq != last item seq rejected fail-closed.
        *mode.lock().unwrap() = "mismatched_next_seq_pull";
        assert!(matches!(
            carrier.pull(&tag, &Cursor::from_u64(5), 10).await,
            Err(CarrierError::Protocol(_))
        ));

        // L1: empty pull response with next_seq = u64::MAX or > i64::MAX or has_more = true rejected fail-closed.
        for bad_empty in ["u64_max_empty_pull", "over_i64_max_empty_pull", "has_more_empty_pull"] {
            *mode.lock().unwrap() = bad_empty;
            assert!(
                matches!(
                    carrier.pull(&tag, &Cursor::from_u64(5), 10).await,
                    Err(CarrierError::Protocol(_))
                ),
                "expected Protocol rejection for {bad_empty}"
            );
        }

        // Legitimate empty pull response after TTL expiry/eviction (after < next_seq <= i64::MAX, has_more = false) succeeds.
        *mode.lock().unwrap() = "expired_tag_empty_pull";
        let ok_empty = carrier.pull(&tag, &Cursor::from_u64(5), 10).await.unwrap();
        assert!(ok_empty.items.is_empty());
        assert!(!ok_empty.has_more);
        assert_eq!(ok_empty.next_cursor, Cursor::from_u64(50));

        // 429 Retry-After clamping (1..=3600) and default (30s) on absent/unparseable values.
        *mode.lock().unwrap() = "rate_limit_huge";
        assert_eq!(
            carrier.pull(&tag, &Cursor::empty(), 10).await.unwrap_err(),
            CarrierError::RateLimited { retry_after: Some(Duration::from_secs(3600)) }
        );
        *mode.lock().unwrap() = "rate_limit_zero";
        assert_eq!(
            carrier.pull(&tag, &Cursor::empty(), 10).await.unwrap_err(),
            CarrierError::RateLimited { retry_after: Some(Duration::from_secs(1)) }
        );
        *mode.lock().unwrap() = "rate_limit_missing";
        assert_eq!(
            carrier.pull(&tag, &Cursor::empty(), 10).await.unwrap_err(),
            CarrierError::RateLimited { retry_after: Some(Duration::from_secs(30)) }
        );
        *mode.lock().unwrap() = "rate_limit_date";
        assert_eq!(
            carrier.pull(&tag, &Cursor::empty(), 10).await.unwrap_err(),
            CarrierError::RateLimited { retry_after: Some(Duration::from_secs(30)) }
        );

        server.abort();
    }

    /// Streaming response body with unknown `SizeHint` (no `Content-Length` header), forcing Hyper to
    /// use chunked transfer encoding on HTTP/1.1 or unsized DATA frames on HTTP/2 so `read_bounded`
    /// exercises its streaming chunk loop (lines 367-374) rather than the `Content-Length` fast path.
    struct ChunkedBody {
        remaining: usize,
        chunk_size: usize,
        fill: u8,
    }

    impl hyper::body::Body for ChunkedBody {
        type Data = HyperBytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            if self.remaining == 0 {
                return std::task::Poll::Ready(None);
            }
            let n = self.remaining.min(self.chunk_size);
            self.remaining -= n;
            std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(HyperBytes::from(vec![
                self.fill;
                n
            ])))))
        }
    }

    #[tokio::test]
    async fn http_mailbox_rejects_chunked_oversized_put_pull_watch_and_caps_error_snippet() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_pem = cert.cert.pem();
        let cert_der = cert.cert.der().clone();
        let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());

        let mut server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
        server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mode = Arc::new(Mutex::new("put"));
        let mode_srv = mode.clone();

        let server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let mode_conn = mode_srv.clone();
                tokio::spawn(async move {
                    let Ok(tls_stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let io = TokioIo::new(tls_stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let mode_req = mode_conn.clone();
                        async move {
                            let _ = req.into_body().collect().await;
                            let current = *mode_req.lock().unwrap();
                            let resp = match current {
                                "put" => Response::builder()
                                    .status(200)
                                    .body(ChunkedBody {
                                        remaining: PUT_RESP_MAX_BYTES + 1,
                                        chunk_size: 16 << 10,
                                        fill: b'p',
                                    })
                                    .unwrap(),
                                "pull" => Response::builder()
                                    .status(200)
                                    .body(ChunkedBody {
                                        remaining: sf::SF_PULL_MAX_BYTES + 1,
                                        chunk_size: 256 << 10,
                                        fill: b'd',
                                    })
                                    .unwrap(),
                                "watch" => Response::builder()
                                    .status(200)
                                    .body(ChunkedBody {
                                        remaining: WATCH_RESP_MAX_BYTES + 1,
                                        chunk_size: 32 << 10,
                                        fill: b'w',
                                    })
                                    .unwrap(),
                                _ => Response::builder()
                                    .status(400)
                                    .body(ChunkedBody {
                                        remaining: ERR_BODY_MAX_BYTES * 8,
                                        chunk_size: 512,
                                        fill: b'e',
                                    })
                                    .unwrap(),
                            };
                            Ok::<_, std::convert::Infallible>(resp)
                        }
                    });
                    let _ = AutoBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });

        let base_url = format!("https://localhost:{port}");
        let tls = build_tls_config(Some(cert_pem.as_bytes())).unwrap();
        let transport = HttpTransport::new(tls, EgressPolicy::AllowLoopback, None).unwrap();
        let carrier = HttpMailboxCarrier::from_transport(&transport, &base_url).unwrap();

        let keys = sf::CarrierKeys::from_ikm(&[0x55; 32]);
        let wire = vec![0u8; sf::SF_BUCKETS[0]];

        // Chunked oversized PUT response hits streaming cap (not Content-Length fast-path).
        *mode.lock().unwrap() = "put";
        let err = carrier.put(&keys.tag, &keys.write_sk, wire.clone()).await.unwrap_err();
        match err {
            CarrierError::Protocol(msg) => {
                assert!(msg.contains("response body exceeded limit"), "unexpected message: {msg}");
            }
            other => panic!("expected Protocol error for chunked oversized put, got {other:?}"),
        }

        // Chunked oversized PULL response hits streaming cap.
        *mode.lock().unwrap() = "pull";
        let err = carrier.pull(&keys.tag, &Cursor::empty(), 10).await.unwrap_err();
        match err {
            CarrierError::Protocol(msg) => {
                assert!(msg.contains("response body exceeded limit"), "unexpected message: {msg}");
            }
            other => panic!("expected Protocol error for chunked oversized pull, got {other:?}"),
        }

        // Chunked oversized WATCH response hits streaming cap.
        *mode.lock().unwrap() = "watch";
        let err = carrier
            .watch(&[(keys.tag, Cursor::empty())], Duration::from_secs(1))
            .await
            .unwrap_err();
        match err {
            CarrierError::Protocol(msg) => {
                assert!(msg.contains("response body exceeded limit"), "unexpected message: {msg}");
            }
            other => panic!("expected Protocol error for chunked oversized watch, got {other:?}"),
        }

        // Chunked oversized error response is bounded to ERR_BODY_MAX_BYTES (1024).
        *mode.lock().unwrap() = "err";
        let err = carrier.put(&keys.tag, &keys.write_sk, wire).await.unwrap_err();
        match err {
            CarrierError::Rejected(400, detail) => {
                assert_eq!(detail.len(), ERR_BODY_MAX_BYTES);
                assert!(detail.bytes().all(|b| b == b'e'));
            }
            other => panic!("expected Rejected(400, ..) with bounded snippet, got {other:?}"),
        }

        server.abort();
    }

    struct PacedBody {
        steps: std::collections::VecDeque<(Duration, HyperBytes)>,
        sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    }

    impl hyper::body::Body for PacedBody {
        type Data = HyperBytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            if let Some(sleep) = self.sleep.as_mut() {
                match sleep.as_mut().poll(cx) {
                    std::task::Poll::Pending => return std::task::Poll::Pending,
                    std::task::Poll::Ready(()) => self.sleep = None,
                }
            }
            let Some((delay, chunk)) = self.steps.pop_front() else {
                return std::task::Poll::Ready(None);
            };
            if !delay.is_zero() {
                let mut timer = Box::pin(tokio::time::sleep(delay));
                if timer.as_mut().poll(cx).is_pending() {
                    self.steps.push_front((Duration::ZERO, chunk));
                    self.sleep = Some(timer);
                    return std::task::Poll::Pending;
                }
            }
            std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(chunk))))
        }
    }

    #[tokio::test]
    async fn http_mailbox_pull_idle_vs_total_timeouts_and_paced_max_bucket() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_pem = cert.cert.pem();
        let cert_der = cert.cert.der().clone();
        let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());

        let mut server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
        server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let max_bucket_len = *sf::SF_BUCKETS.last().unwrap();
        let max_wire = vec![0xABu8; max_bucket_len];
        let max_page = Arc::new(sf::encode_pull_response(1, false, &[(1, max_wire.as_slice())]).unwrap());
        let small_wire = vec![0xCDu8; sf::SF_BUCKETS[0]];
        let small_page = Arc::new(sf::encode_pull_response(1, false, &[(1, small_wire.as_slice())]).unwrap());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mode = Arc::new(Mutex::new("paced_max"));
        let mode_srv = mode.clone();
        let stalled_body_headers_sent = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stalled_body_headers_sent_srv = stalled_body_headers_sent.clone();
        let max_page_srv = max_page.clone();
        let small_page_srv = small_page.clone();

        let server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let mode_conn = mode_srv.clone();
                let stalled_conn = stalled_body_headers_sent_srv.clone();
                let max_page_conn = max_page_srv.clone();
                let small_page_conn = small_page_srv.clone();
                tokio::spawn(async move {
                    let Ok(tls_stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let io = TokioIo::new(tls_stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let mode_req = mode_conn.clone();
                        let stalled_req = stalled_conn.clone();
                        let max_page_req = max_page_conn.clone();
                        let small_page_req = small_page_conn.clone();
                        async move {
                            let _ = req.into_body().collect().await;
                            let current = *mode_req.lock().unwrap();
                            let mut steps = std::collections::VecDeque::new();
                            match current {
                                "paced_max" => {
                                    // Stream a full 16 MiB + 64 KiB encoded page across 6 paced chunks
                                    // (~1500 ms total > 1000 ms idle timeout, with 300 ms gaps < 1000 ms,
                                    // leaving generous headroom for cold debug TLS 1.3 PQ handshakes on CI).
                                    let chunk_size = max_page_req.len().div_ceil(6);
                                    for (idx, slice) in max_page_req.chunks(chunk_size).enumerate() {
                                        let delay = if idx == 0 { Duration::ZERO } else { Duration::from_millis(300) };
                                        steps.push_back((delay, HyperBytes::copy_from_slice(slice)));
                                    }
                                }
                                "no_headers" => {
                                    tokio::time::sleep(Duration::from_millis(2_000)).await;
                                    steps.push_back((Duration::ZERO, HyperBytes::copy_from_slice(&small_page_req)));
                                }
                                "stalled_body" => {
                                    // Transport stall: initial 8 bytes followed by silence > idle timeout.
                                    stalled_req.store(true, std::sync::atomic::Ordering::SeqCst);
                                    steps.push_back((Duration::ZERO, HyperBytes::copy_from_slice(&small_page_req[..8])));
                                    steps.push_back((Duration::from_millis(2_000), HyperBytes::copy_from_slice(&small_page_req[8..])));
                                }
                                "exceed_total" => {
                                    // Steady nonempty chunks every 120 ms (< 700 ms idle) past 1000 ms total timeout.
                                    for byte in small_page_req.iter().take(15) {
                                        steps.push_back((Duration::from_millis(120), HyperBytes::copy_from_slice(&[*byte])));
                                    }
                                    steps.push_back((Duration::from_millis(120), HyperBytes::copy_from_slice(&small_page_req[15..])));
                                }
                                _ => {}
                            }
                            let resp = Response::builder()
                                .status(200)
                                .header(sf::HEADER_STORE_EPOCH, "0123456789abcdef")
                                .body(PacedBody { steps, sleep: None })
                                .unwrap();
                            Ok::<_, std::convert::Infallible>(resp)
                        }
                    });
                    let _ = AutoBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });

        let base_url = format!("https://localhost:{port}");
        let tls = build_tls_config(Some(cert_pem.as_bytes())).unwrap();
        let transport = HttpTransport::new(tls, EgressPolicy::AllowLoopback, None).unwrap();
        let keys = sf::CarrierKeys::from_ikm(&[0x77; 32]);

        // 1. Paced max-bucket page (> idle timeout total, each gap < idle timeout) decodes cleanly.
        *mode.lock().unwrap() = "paced_max";
        let carrier = HttpMailboxCarrier::from_transport(&transport, &base_url)
            .unwrap()
            .with_timeouts(PUT_TIMEOUT, Duration::from_secs(10), WATCH_EXTRA)
            .with_pull_idle_timeout(Duration::from_millis(1_000));
        let page = carrier.pull(&keys.tag, &Cursor::empty(), 10).await.unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].wire.len(), max_bucket_len);
        assert_eq!(page.items[0].wire, max_wire);

        // 2. No headers within idle timeout -> CarrierError::Timeout (fast, well under 10s total).
        *mode.lock().unwrap() = "no_headers";
        let carrier_hdr = HttpMailboxCarrier::from_transport(&transport, &base_url)
            .unwrap()
            .with_timeouts(PUT_TIMEOUT, Duration::from_secs(10), WATCH_EXTRA)
            .with_pull_idle_timeout(Duration::from_millis(500));
        let err = carrier_hdr.pull(&keys.tag, &Cursor::empty(), 10).await.unwrap_err();
        assert!(matches!(err, CarrierError::Timeout), "expected Timeout for stalled headers, got {err:?}");

        // 3. Headers then transport body stall > idle timeout -> CarrierError::Timeout.
        *mode.lock().unwrap() = "stalled_body";
        let carrier_body = HttpMailboxCarrier::from_transport(&transport, &base_url)
            .unwrap()
            .with_timeouts(PUT_TIMEOUT, Duration::from_secs(10), WATCH_EXTRA)
            .with_pull_idle_timeout(Duration::from_millis(700));
        let err = carrier_body.pull(&keys.tag, &Cursor::empty(), 10).await.unwrap_err();
        assert!(
            stalled_body_headers_sent.load(std::sync::atomic::Ordering::SeqCst),
            "server must have sent headers before body idle timeout fired"
        );
        assert!(matches!(err, CarrierError::Timeout), "expected Timeout for stalled body, got {err:?}");

        // 4. Steady nonempty chunks exceeding total pull_timeout -> CarrierError::Timeout.
        *mode.lock().unwrap() = "exceed_total";
        let carrier_tot = HttpMailboxCarrier::from_transport(&transport, &base_url)
            .unwrap()
            .with_timeouts(PUT_TIMEOUT, Duration::from_millis(1_000), WATCH_EXTRA)
            .with_pull_idle_timeout(Duration::from_millis(700));
        let err = carrier_tot.pull(&keys.tag, &Cursor::empty(), 10).await.unwrap_err();
        assert!(matches!(err, CarrierError::Timeout), "expected Timeout when exceeding total timeout, got {err:?}");

        server.abort();
    }

    struct ScriptedChunks(std::collections::VecDeque<(Duration, Vec<u8>)>);

    impl ChunkSource for ScriptedChunks {
        async fn next_chunk(&mut self) -> Result<Option<impl AsRef<[u8]>>, CarrierError> {
            let Some((delay, bytes)) = self.0.pop_front() else {
                return Ok(None);
            };
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            Ok(Some(bytes))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn read_chunks_bounded_empty_chunks_do_not_reset_idle_deadline() {
        // Every individual gap is 40 ms (< 100 ms idle), so if empty chunks reset the idle deadline
        // this stream would succeed; because only nonempty chunks reset the deadline, it must time out.
        let mut empty_stream = ScriptedChunks(std::collections::VecDeque::from(vec![
            (Duration::ZERO, b"head".to_vec()),
            (Duration::from_millis(40), Vec::new()),
            (Duration::from_millis(40), Vec::new()),
            (Duration::from_millis(40), Vec::new()),
            (Duration::from_millis(40), b"tail".to_vec()),
        ]));
        let err = read_chunks_bounded(&mut empty_stream, 1024, Some(Duration::from_millis(100)))
            .await
            .unwrap_err();
        assert!(matches!(err, CarrierError::Timeout), "expected Timeout on empty-chunk stall, got {err:?}");

        // Nonempty chunks every 60 ms (< 100 ms idle) spanning 240 ms (> 100 ms idle) must succeed.
        let mut progress_stream = ScriptedChunks(std::collections::VecDeque::from(vec![
            (Duration::from_millis(60), b"aa".to_vec()),
            (Duration::from_millis(60), b"bb".to_vec()),
            (Duration::from_millis(60), b"cc".to_vec()),
            (Duration::from_millis(60), b"dd".to_vec()),
        ]));
        let body = read_chunks_bounded(&mut progress_stream, 1024, Some(Duration::from_millis(100)))
            .await
            .unwrap();
        assert_eq!(body, b"aabbccdd");

        // Exceeding max_bytes fails with Protocol error.
        let mut oversized = ScriptedChunks(std::collections::VecDeque::from(vec![
            (Duration::ZERO, vec![1u8; 8]),
            (Duration::ZERO, vec![2u8; 8]),
        ]));
        let err = read_chunks_bounded(&mut oversized, 10, Some(Duration::from_millis(100)))
            .await
            .unwrap_err();
        assert!(matches!(err, CarrierError::Protocol(_)), "expected Protocol on oversized body, got {err:?}");
    }
}
