//! `letmeknow serve`: dual-plane HTTPS (HTTP/2 + HTTP/1.1) membership authority (Plane 1) and
//! blind store-and-forward carrier (Plane 2).

pub mod carrier;

use std::{
    collections::{HashMap, VecDeque},
    fmt,
    future::Future,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context as TaskContext, Poll},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use http::{Method, Request, Response, StatusCode, Version, header};
use http_body_util::{BodyExt, Full};
use hyper::{
    body::{Body, Bytes, Frame, Incoming, SizeHint},
    service::{Service as HyperService, service_fn},
};
use hyper_util::rt::{TokioIo, TokioTimer};
use lmk_membership::{
    quota::{Source, sources},
    service::{Admission, Policy, Route, Service},
    store::Store,
};
use lmk_proto::{
    carrier::check_carrier_url,
    directory::{self, Directory},
    group,
    membership::MAX_BODY,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use socket2::{Domain, Socket, Type};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    task::{JoinHandle, JoinSet},
    time::{Instant, Sleep, sleep, sleep_until, timeout},
};
use tokio_rustls_acme::{AcmeConfig, caches::DirCache};
use tokio_stream::StreamExt;

pub use carrier::{CarrierPolicy, CarrierService};

/// How long a connection has for its TLS handshake and for its request's headers on port 80.
const HANDSHAKE: Duration = Duration::from_secs(10);
/// How long accepting waits after an error (such as running out of file descriptors).
const ACCEPT: Duration = Duration::from_millis(100);
/// How long an HTTP/1.1 connection waits for request headers, idle between requests included.
const HEADERS: Duration = Duration::from_secs(20);
/// Maximum time to read a Plane 1 membership request body.
const BODY: Duration = Duration::from_secs(15);
/// Per-chunk stall timeout when reading a Plane 1 membership request body.
const BODY_CHUNK_STALL: Duration = Duration::from_secs(10);
/// Initial grace window before enforcing Plane 1 minimum request upload rate.
const BODY_RATE_GRACE: Duration = Duration::from_secs(5);
/// Minimum average Plane 1 request upload progress (bytes/s) after `BODY_RATE_GRACE`.
const BODY_MIN_BYTES_PER_SEC: u64 = 64 << 10;
/// Small initial in-flight byte allowance before Plane 1 request body chunks arrive.
const MEMBERSHIP_INITIAL_ADMIT: usize = 4 << 10;
/// Maximum time a Plane 1 membership response may take to drain per stream.
const DRAIN: Duration = Duration::from_secs(30);
/// Initial grace window before enforcing Plane 1 minimum response drain rate.
const DRAIN_RATE_GRACE: Duration = Duration::from_secs(5);
/// Minimum average Plane 1 response drain progress (bytes/s) after `DRAIN_RATE_GRACE`.
const DRAIN_MIN_BYTES_PER_SEC: u64 = 64 << 10;
/// Maximum time a non-streaming (`full_body`) response may take to drain.
const SMALL_DRAIN: Duration = Duration::from_secs(15);
/// Maximum time active connections are allowed to drain during graceful shutdown.
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(5);
/// Maximum concurrent TCP connections on the port 80 HTTP redirect listener.
const HTTP_MAX_CONNECTIONS: usize = 256;
/// Default HTTP/2 idle timeout with 0 active streams before graceful close.
pub const H2_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// Default global concurrent TLS connection limit.
pub const MAX_CONNECTIONS_DEFAULT: usize = 4_096;
/// Default per-IP concurrent TLS connection limit.
pub const MAX_CONNECTIONS_PER_IP_DEFAULT: usize = 32;
/// HTTP/2 PING keepalive cadence, timeout, concurrency, and memory-bounded flow-control windows.
const H2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const H2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(20);
const H2_MAX_CONCURRENT_STREAMS: u32 = 64;
const H2_INITIAL_STREAM_WINDOW: u32 = 256 << 10;
const H2_INITIAL_CONN_WINDOW: u32 = 512 << 10;
const H2_MAX_SEND_BUF_SIZE: usize = 64 << 10;
const H2_GRACEFUL_CLOSE_WAIT: Duration = Duration::from_secs(2);
/// Response body chunk size yielded to Hyper.
const CHUNK: usize = 64 << 10;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type BoxBody = http_body_util::combinators::BoxBody<Bytes, BoxError>;

pub(crate) fn full_body(bytes: impl Into<Bytes>) -> BoxBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

pub(crate) fn bounded_body(
    bytes: impl Into<Bytes>,
    deadline_tx: watch::Sender<Option<Instant>>,
) -> BoxBody {
    bounded_body_with(bytes, SMALL_DRAIN, deadline_tx)
}

fn bounded_body_with(
    bytes: impl Into<Bytes>,
    drain_timeout: Duration,
    deadline_tx: watch::Sender<Option<Instant>>,
) -> BoxBody {
    let data = bytes.into();
    if data.is_empty() {
        full_body(data)
    } else {
        StreamBody::boxed(data, drain_timeout, drain_timeout, None, None, deadline_tx)
    }
}

pub(crate) enum ReadError {
    Timeout,
    TooLarge,
    Other,
    Overloaded,
}

impl From<ReadError> for StatusCode {
    fn from(err: ReadError) -> Self {
        match err {
            ReadError::Timeout => StatusCode::REQUEST_TIMEOUT,
            ReadError::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            ReadError::Other => StatusCode::BAD_REQUEST,
            ReadError::Overloaded => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
}

/// Reads a bounded HTTP request body while enforcing total timeout, per-chunk stall timeout, and
/// minimum average upload rate after a grace period, optionally growing `admission` progressively.
pub(crate) async fn read_limited_body<B>(
    mut body: B,
    max_bytes: usize,
    total_timeout: Duration,
    chunk_stall: Duration,
    rate_grace: Duration,
    min_bytes_per_sec: u64,
    mut admission: Option<(&mut Admission, usize)>,
) -> std::result::Result<Bytes, ReadError>
where
    B: Body<Data = Bytes> + Unpin,
{
    let started = Instant::now();
    let total_deadline = started + total_timeout;
    let mut chunk_deadline = started + chunk_stall;
    let mut chunks: Vec<Bytes> = Vec::new();
    let mut bytes_read: usize = 0;

    let rate_deadline_for = |read: usize| -> Instant {
        let earned_ms =
            (read as u128).saturating_mul(1_000) / (min_bytes_per_sec.max(1) as u128);
        let budget = Duration::from_millis(earned_ms.min(u64::MAX as u128) as u64)
            .max(rate_grace)
            .min(total_timeout);
        started + budget
    };

    loop {
        let step_deadline = total_deadline
            .min(chunk_deadline)
            .min(rate_deadline_for(bytes_read));

        let frame = match timeout_at_deadline(step_deadline, body.frame()).await {
            Err(_) => return Err(ReadError::Timeout),
            Ok(None) => break,
            Ok(Some(Ok(frame))) => frame,
            Ok(Some(Err(_))) => return Err(ReadError::Other),
        };

        if let Ok(data) = frame.into_data()
            && !data.is_empty()
        {
            bytes_read = bytes_read
                .checked_add(data.len())
                .ok_or(ReadError::TooLarge)?;
            if bytes_read > max_bytes {
                return Err(ReadError::TooLarge);
            }
            if let Some((adm, _)) = admission.as_mut()
                && (bytes_read as u64) > adm.bytes()
                && adm.try_resize(bytes_read as u64).is_err()
            {
                return Err(ReadError::Overloaded);
            }
            chunks.push(data);
            chunk_deadline = Instant::now() + chunk_stall;
        }

        // Enforce total and minimum-progress deadlines even when frames arrive without
        // blocking (e.g. continuous 1-byte trickle below `min_bytes_per_sec` past `rate_grace`).
        let now_inst = Instant::now();
        if now_inst >= total_deadline {
            return Err(ReadError::Timeout);
        }
        if bytes_read < max_bytes && now_inst >= rate_deadline_for(bytes_read) {
            return Err(ReadError::Timeout);
        }
    }

    if let Some((adm, min_keep)) = admission {
        adm.keep(bytes_read.max(min_keep));
    }

    Ok(match chunks.len() {
        0 => Bytes::new(),
        1 => chunks.pop().unwrap(),
        _ => {
            let mut out = Vec::with_capacity(bytes_read);
            for chunk in chunks {
                out.extend_from_slice(&chunk);
            }
            Bytes::from(out)
        }
    })
}

async fn timeout_at_deadline<F: Future>(
    deadline: Instant,
    future: F,
) -> std::result::Result<F::Output, tokio::time::error::Elapsed> {
    tokio::time::timeout_at(deadline, future).await
}

#[derive(Debug)]
struct StreamTimedOut;

impl fmt::Display for StreamTimedOut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("response stream timed out")
    }
}

impl std::error::Error for StreamTimedOut {}

#[derive(Clone, Copy)]
pub(crate) struct DrainRate {
    pub grace: Duration,
    pub min_bytes_per_sec: u64,
}

/// Per-stream timeout-enforcing response body holding its in-flight [`Admission`] guard.
///
/// Enforces a total drain deadline, a per-chunk stall deadline, and an optional minimum average
/// drain rate after a grace window inside [`Body::poll_frame`], progressively releasing
/// [`Admission`] bytes as chunks drain, AND signals the active deadline to the stream's executor
/// so stalled HTTP/2 streams reset individually (`RST_STREAM`) even while blocked on flow-control
/// capacity, immediately releasing their [`Admission`] guard without affecting sibling streams on
/// the same connection.
pub(crate) struct StreamBody {
    data: Bytes,
    started: Instant,
    sent: usize,
    total_timeout: Duration,
    total_deadline: Pin<Box<Sleep>>,
    chunk_stall: Duration,
    rate: Option<DrainRate>,
    step_deadline: Pin<Box<Sleep>>,
    deadline_tx: watch::Sender<Option<Instant>>,
    admission: Option<Admission>,
}

impl StreamBody {
    pub(crate) fn boxed(
        data: Bytes,
        total_timeout: Duration,
        chunk_stall: Duration,
        rate: Option<DrainRate>,
        admission: Option<Admission>,
        deadline_tx: watch::Sender<Option<Instant>>,
    ) -> BoxBody {
        let now = Instant::now();
        let total_at = now + total_timeout;
        let mut body = StreamBody {
            data,
            started: now,
            sent: 0,
            total_timeout,
            total_deadline: Box::pin(sleep_until(total_at)),
            chunk_stall,
            rate,
            step_deadline: Box::pin(sleep_until(total_at)),
            deadline_tx,
            admission,
        };
        let step_at = body.next_step_deadline(now);
        body.step_deadline.as_mut().reset(step_at);
        body.deadline_tx.send_replace(Some(step_at));
        body.boxed()
    }

    fn next_step_deadline(&self, now: Instant) -> Instant {
        let mut next = (now + self.chunk_stall).min(self.total_deadline.deadline());
        if let Some(rate) = self.rate
            && rate.min_bytes_per_sec > 0
        {
            let earned_ms =
                (self.sent as u128).saturating_mul(1_000) / (rate.min_bytes_per_sec as u128);
            let budget = Duration::from_millis(earned_ms.min(u64::MAX as u128) as u64)
                .max(rate.grace)
                .min(self.total_timeout);
            next = next.min(self.started + budget);
        }
        next
    }
}

impl Drop for StreamBody {
    fn drop(&mut self) {
        self.deadline_tx.send_replace(None);
    }
}

impl Body for StreamBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.data.is_empty() {
            if let Some(admission) = self.admission.as_mut() {
                admission.keep(0);
            }
            return Poll::Ready(None);
        }
        let now = Instant::now();
        if now >= self.total_deadline.deadline()
            || now >= self.step_deadline.deadline()
            || self.total_deadline.as_mut().poll(cx).is_ready()
            || self.step_deadline.as_mut().poll(cx).is_ready()
        {
            return Poll::Ready(Some(Err(Box::new(StreamTimedOut))));
        }

        // Release bytes already consumed by Hyper on prior `poll_frame` calls before yielding the
        // next chunk, keeping the currently buffered chunk accounted until Hyper polls again.
        let remaining = self.data.len();
        if let Some(admission) = self.admission.as_mut() {
            admission.keep(remaining);
        }

        let n = self.data.len().min(CHUNK);
        let chunk = self.data.split_to(n);
        self.sent = self.sent.saturating_add(n);
        let next_at = self.next_step_deadline(now);
        self.step_deadline.as_mut().reset(next_at);
        self.deadline_tx.send_replace(Some(next_at));
        Poll::Ready(Some(Ok(Frame::data(chunk))))
    }

    fn is_end_stream(&self) -> bool {
        self.data.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.data.len() as u64)
    }
}

/// TLS certificate source for `letmeknow serve`.
pub enum Certificate {
    /// From Let's Encrypt, by TLS-ALPN-01 on the HTTPS port; cached in the state directory.
    Acme { contact: Option<String> },
    /// PEM files: a certificate chain and its key.
    Files { chain: PathBuf, key: PathBuf },
}

#[derive(Clone, Copy)]
struct ServeTimeouts {
    handshake: Duration,
    headers: Duration,
    body: Duration,
    drain: Duration,
    small_drain: Duration,
}

/// Server configuration for dual-plane `letmeknow serve`.
pub struct ServeConfig {
    pub domain: String,
    pub https_port: u16,
    /// Redirects HTTP requests on port 80 to HTTPS (`301`); `None` leaves it closed.
    pub http_port: Option<u16>,
    /// Holds membership state, ACME cache, and the default carrier state directory.
    pub state: PathBuf,
    pub certificate: Certificate,
    /// Plane 1 membership authority policy (`None` disables `/membership/*` and `/.well-known/letmeknow.json`).
    pub membership: Option<Policy>,
    /// Plane 2 blind store-and-forward carrier policy (`None` disables `/sf/1/*`).
    pub carrier: Option<CarrierPolicy>,
    /// Explicit single carrier base URL advertised in `Directory.carriers`.
    /// When `None` and `carrier.is_some()`, defaults to `["https://<domain>"]`; when `None` and
    /// `carrier.is_none()`, advertises `[]`.
    pub advertise_carrier: Option<String>,
    /// Maximum concurrent TCP/TLS connections across all clients (default `4096`).
    pub max_connections: usize,
    /// Maximum concurrent TCP/TLS connections per client IP (default `32`).
    pub max_connections_per_ip: usize,
    /// Maximum idle duration for an HTTP/2 connection with 0 active streams (default `90 s`).
    pub h2_idle_timeout: Duration,
    /// TLS handshake and port-80 header/drain timeout (default `10 s`).
    pub handshake_timeout: Duration,
    /// HTTP/1.1 request header read and idle-between-requests timeout (default `20 s`).
    pub headers_timeout: Duration,
    /// Maximum time to read a Plane 1 membership request body (default `15 s`).
    pub body_timeout: Duration,
    /// Maximum time a Plane 1 membership response may take to drain per stream (default `30 s`).
    pub drain_timeout: Duration,
    /// Maximum time a small response or H2 fallback stream may take to drain (default `15 s`).
    pub small_drain_timeout: Duration,
    /// Test-only fast SQLite mode (`PRAGMA synchronous = OFF; fullfsync = OFF;` on membership DB).
    /// Absent in release builds so production binaries always enforce full durability.
    #[cfg(any(test, debug_assertions))]
    pub fast_sqlite_for_test: bool,
}

impl ServeConfig {
    pub fn new(domain: impl Into<String>, state: impl Into<PathBuf>) -> Self {
        ServeConfig {
            domain: domain.into(),
            https_port: 443,
            http_port: Some(80),
            state: state.into(),
            certificate: Certificate::Acme { contact: None },
            membership: Some(Policy::default()),
            carrier: Some(CarrierPolicy::default()),
            advertise_carrier: None,
            max_connections: MAX_CONNECTIONS_DEFAULT,
            max_connections_per_ip: MAX_CONNECTIONS_PER_IP_DEFAULT,
            h2_idle_timeout: H2_IDLE_TIMEOUT,
            handshake_timeout: HANDSHAKE,
            headers_timeout: HEADERS,
            body_timeout: BODY,
            drain_timeout: DRAIN,
            small_drain_timeout: SMALL_DRAIN,
            #[cfg(any(test, debug_assertions))]
            fast_sqlite_for_test: false,
        }
    }

    fn timeouts(&self) -> ServeTimeouts {
        ServeTimeouts {
            handshake: self.handshake_timeout,
            headers: self.headers_timeout,
            body: self.body_timeout,
            drain: self.drain_timeout,
            small_drain: self.small_drain_timeout,
        }
    }

    fn open_membership_store(&self) -> Result<Store> {
        #[cfg(any(test, debug_assertions))]
        if self.fast_sqlite_for_test {
            return Store::open_fast_for_test(&self.state);
        }
        Store::open(&self.state)
    }

    fn init_membership_store(&self) -> Result<Store> {
        #[cfg(any(test, debug_assertions))]
        if self.fast_sqlite_for_test {
            return Store::initialize_fast_for_test(&self.state);
        }
        Store::initialize(&self.state)
    }

    /// Where the service is published: `host`, or `host:port` off port 443.
    pub fn domain(&self) -> String {
        match self.https_port {
            443 => self.domain.clone(),
            port => format!("{}:{port}", self.domain),
        }
    }

    /// Canonical `https://<domain>` base URL of this server.
    pub fn base_url(&self) -> String {
        directory::carrier_url(&self.domain())
    }

    /// Validated `Directory.carriers` list for `/.well-known/letmeknow.json`.
    pub fn advertised_carriers(&self) -> Result<Vec<String>> {
        if let Some(url) = &self.advertise_carrier {
            check_carrier_url(url)?;
            return Ok(vec![url.clone()]);
        }
        if self.carrier.is_some() {
            let default_url = self.base_url();
            check_carrier_url(&default_url)?;
            return Ok(vec![default_url]);
        }
        Ok(Vec::new())
    }

    /// The address members put in their settings: the membership authority's key and domain.
    pub fn service(&self) -> Result<group::Service> {
        ensure!(
            self.membership.is_some(),
            "membership role is disabled on this server"
        );
        let store = self.open_membership_store().with_context(|| {
            format!(
                "opening the service's state in {}; make a new one with `serve --initialize`",
                self.state.display()
            )
        })?;
        let key = store.key().verifying_key();
        directory::check_domain(&self.domain())?;
        Ok(group::Service::Serve {
            key: (*key.as_bytes()).into(),
            domain: self.domain(),
            rest: Default::default(),
        })
    }

    /// Initializes the Plane 1 membership authority state directory.
    pub fn initialize(&self) -> Result<group::Service> {
        ensure!(
            self.membership.is_some(),
            "--initialize requires --membership=true"
        );
        directory::check_domain(&self.domain())?;
        drop(self.init_membership_store()?);
        self.service()
    }
}

/// Subnet-aware concurrent connection tracker (IPv4 `/32`, IPv6 `/64`, and IPv6 `/48` at `16x`,
/// capped at `max(max_per_source, max_total / 8)`) with RAII drop guard and redacted `Debug`
/// (zero PII).
pub struct IpConnLimiter {
    max_per_source: usize,
    max_total: usize,
    counts: Mutex<HashMap<Source, usize>>,
}

impl fmt::Debug for IpConnLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpConnLimiter")
            .field("max_per_source", &self.max_per_source)
            .field("max_total", &self.max_total)
            .field("tracked_sources", &self.counts.lock().unwrap().len())
            .finish()
    }
}

impl IpConnLimiter {
    pub fn new(max_per_source: usize, max_total: usize) -> Arc<Self> {
        Arc::new(Self {
            max_per_source: max_per_source.max(1),
            max_total: max_total.max(1),
            counts: Mutex::new(HashMap::new()),
        })
    }

    pub fn try_acquire(self: &Arc<Self>, raw_ip: IpAddr) -> Option<IpConnGuard> {
        let keys = sources(raw_ip);
        let mut counts = self.counts.lock().unwrap();
        for &(source, scale) in &keys {
            let scaled = self.max_per_source.saturating_mul(scale as usize);
            let limit = if scale > 1 {
                scaled.min((self.max_total / 8).max(self.max_per_source))
            } else {
                scaled
            };
            if counts.get(&source).copied().unwrap_or(0) >= limit {
                return None;
            }
        }
        for &(source, _) in &keys {
            *counts.entry(source).or_insert(0) += 1;
        }
        Some(IpConnGuard {
            limiter: self.clone(),
            sources: keys,
        })
    }

    /// Number of currently tracked source keys (for tests/diagnostics; redacts all addresses).
    pub fn tracked_sources(&self) -> usize {
        self.counts.lock().unwrap().len()
    }
}

pub struct IpConnGuard {
    limiter: Arc<IpConnLimiter>,
    sources: Vec<(Source, u64)>,
}

impl Drop for IpConnGuard {
    fn drop(&mut self) {
        let mut counts = self.limiter.counts.lock().unwrap();
        for &(source, _) in &self.sources {
            if let Some(count) = counts.get_mut(&source) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    counts.remove(&source);
                }
            }
        }
    }
}

enum Tls {
    Acme(tokio_rustls_acme::AcmeAcceptor, Arc<rustls::ServerConfig>),
    Files(tokio_rustls::TlsAcceptor),
}

fn rustls_builder() -> rustls::ConfigBuilder<rustls::ServerConfig, rustls::server::WantsServerCert> {
    rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("aws-lc-rs supports the default versions")
    .with_no_client_auth()
}

fn ensure_pq_default_provider() -> Result<()> {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }
    let active = rustls::crypto::CryptoProvider::get_default()
        .context("installing post-quantum rustls CryptoProvider failed")?;
    ensure!(
        active.kx_groups.first().map(|g| g.name()) == Some(rustls::NamedGroup::X25519MLKEM768),
        "installed rustls default CryptoProvider does not prefer X25519MLKEM768 (got {:?})",
        active.kx_groups.first().map(|g| g.name()),
    );
    Ok(())
}

fn with_alpn(mut config: rustls::ServerConfig) -> Arc<rustls::ServerConfig> {
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(config)
}

fn build_acme_tls(
    domain: &str,
    contact: Option<&str>,
    cache_dir: PathBuf,
) -> Result<(
    tokio_rustls_acme::AcmeState<std::io::Error, std::io::Error>,
    tokio_rustls_acme::AcmeAcceptor,
    Arc<rustls::ServerConfig>,
)> {
    // `tokio-rustls-acme` constructs both its ACME client (`AcmeConfig::new`) and its
    // TLS-ALPN-01 `AcmeAcceptor` via rustls's bare process-default builders.
    ensure_pq_default_provider()?;
    let state = AcmeConfig::new([domain])
        .contact(contact.iter().map(|c| format!("mailto:{c}")))
        .directory_lets_encrypt(true)
        .cache(DirCache::new(cache_dir))
        .state();
    let server_config = with_alpn(rustls_builder().with_cert_resolver(state.resolver()));
    let acceptor = state.acceptor();
    Ok((state, acceptor, server_config))
}

#[doc(hidden)]
pub fn check_acme_tls_init(domain: &str, contact: Option<&str>, cache_dir: PathBuf) -> Result<()> {
    let (_state, _acceptor, _server_config) = build_acme_tls(domain, contact, cache_dir)?;
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let ctrl_c = tokio::signal::ctrl_c();
        match sigterm.as_mut() {
            Some(term) => {
                tokio::select! {
                    _ = ctrl_c => {}
                    _ = term.recv() => {}
                }
            }
            None => {
                let _ = ctrl_c.await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Runs the HTTPS (and optional HTTP redirect) server until `SIGTERM` or `SIGINT`,
/// then gracefully drains active connections and runs final SQLite WAL checkpoints.
pub async fn serve(config: ServeConfig) -> Result<()> {
    serve_with_shutdown(config, shutdown_signal()).await
}

/// Runs the HTTPS (and optional HTTP redirect) server until `shutdown` resolves, then drains
/// active connections via `graceful_shutdown()` with a 5 s bound, aborts background maintainers,
/// and runs a final SQLite WAL checkpoint on `membership.db` and `carrier.db`.
pub async fn serve_with_shutdown(
    config: ServeConfig,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    ensure!(
        config.membership.is_some() || config.carrier.is_some(),
        "at least one of membership or carrier must be enabled"
    );
    directory::check_domain(&config.domain())?;
    let advertised_carriers = config.advertised_carriers()?;
    let base_url = config.base_url();
    let max_connections = config.max_connections.max(1);
    let max_connections_per_ip = config.max_connections_per_ip.max(1);
    let h2_idle_timeout = config.h2_idle_timeout;
    let timeouts = config.timeouts();

    // Critical side-effect ordering: when membership is enabled, open `membership.db` BEFORE
    // opening `carrier.db`, creating ACME dirs, or binding listeners.
    let membership_store = match config.membership.as_ref() {
        Some(_) => Some(config.open_membership_store()?),
        None => None,
    };

    let carrier_service = match config.carrier {
        Some(carrier_policy) => Some(CarrierService::open(config.state.clone(), carrier_policy)?),
        None => None,
    };

    let mut acme_task: Option<JoinHandle<()>> = None;
    let tls = match &config.certificate {
        Certificate::Acme { contact } => {
            let (mut state, acceptor, server_config) =
                build_acme_tls(&config.domain, contact.as_deref(), config.state.join("acme"))?;
            acme_task = Some(tokio::spawn(async move {
                while let Some(event) = state.next().await {
                    match event {
                        Ok(ok) => tracing::info!("acme: {ok:?}"),
                        Err(err) => tracing::warn!("acme: {err:?}"),
                    }
                }
            }));
            Tls::Acme(acceptor, server_config)
        }
        Certificate::Files { chain, key } => {
            let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(chain)?
                .collect::<Result<_, _>>()
                .context("reading the certificate")?;
            let key = PrivateKeyDer::from_pem_file(key).context("reading the key")?;
            let server_config = with_alpn(rustls_builder().with_single_cert(chain, key)?);
            Tls::Files(tokio_rustls::TlsAcceptor::from(server_config))
        }
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let https = listen_all(config.https_port)?;
    let mut http_task: Option<JoinHandle<()>> = None;
    if let Some(port) = config.http_port {
        let http = listen_all(port)?;
        let http_max = max_connections.min(HTTP_MAX_CONNECTIONS);
        http_task = Some(tokio::spawn(redirect(
            http,
            base_url,
            http_max,
            max_connections_per_ip,
            timeouts.handshake,
            shutdown_rx.clone(),
        )));
    }

    let (membership_service, directory_bytes, membership_key_hex) =
        match (membership_store, config.membership) {
            (Some(store), Some(policy)) => {
                let key_bytes = *store.key().verifying_key().as_bytes();
                let dir = Bytes::from(serde_json::to_vec(&Directory {
                    key: key_bytes,
                    carriers: advertised_carriers,
                })?);
                let key_hex = hex::encode(key_bytes);
                (Some(Service::new(store, policy)), Some(dir), Some(key_hex))
            }
            _ => (None, None, None),
        };

    let health = Bytes::from(serde_json::to_vec(&serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "membership": membership_key_hex,
        "roles": {
            "membership": membership_service.is_some(),
            "carrier": carrier_service.is_some(),
        }
    }))?);

    let tls = Arc::new(tls);
    let conn_sem = Arc::new(Semaphore::new(max_connections));
    let ip_limiter = IpConnLimiter::new(max_connections_per_ip, max_connections);

    let mut conn_tasks = JoinSet::new();
    tokio::pin!(shutdown);

    loop {
        let (tcp, peer) = tokio::select! {
            biased;
            _ = &mut shutdown => break,
            Some(_) = conn_tasks.join_next(), if !conn_tasks.is_empty() => continue,
            res = https.accept() => match res {
                Ok(pair) => pair,
                Err(_) => {
                    sleep(ACCEPT).await;
                    continue;
                }
            },
        };
        // Enforce global and subnet-aware per-source connection caps BEFORE TLS handshake.
        let Ok(conn_permit) = conn_sem.clone().try_acquire_owned() else {
            drop(tcp);
            continue;
        };
        let Some(ip_guard) = ip_limiter.try_acquire(peer.ip()) else {
            drop(conn_permit);
            drop(tcp);
            continue;
        };

        let (tls, health, directory, membership, carrier) = (
            tls.clone(),
            health.clone(),
            directory_bytes.clone(),
            membership_service.clone(),
            carrier_service.clone(),
        );
        let mut conn_shutdown = shutdown_rx.clone();
        conn_tasks.spawn(async move {
            let _conn_permit = conn_permit;
            let _ip_guard = ip_guard;

            let handshake = timeout(timeouts.handshake, async move {
                match &*tls {
                    Tls::Files(acceptor) => acceptor.accept(tcp).await.ok(),
                    Tls::Acme(acceptor, server_config) => match acceptor.accept(tcp).await {
                        Ok(Some(start)) => start.into_stream(server_config.clone()).await.ok(),
                        _ => None,
                    },
                }
            });
            let stream = tokio::select! {
                biased;
                _ = conn_shutdown.changed() => return,
                res = handshake => res.ok().flatten(),
            };
            let Some(stream) = stream else { return };

            let is_h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());

            // Per-stream deadline channels for HTTP/2 (one per spawned stream via `StreamExecutor`),
            // an H2 idle-connection timer (90s with 0 active streams), and a single-stream drain
            // deadline channel for HTTP/1.1 (never touched by HTTP/2 streams).
            let h2_streams = Arc::new(Mutex::new(VecDeque::new()));
            let active_h2_streams = Arc::new(Mutex::new(0usize));
            let initial_h2_idle = is_h2.then(|| Instant::now() + h2_idle_timeout);
            let (h2_idle_tx, mut h2_idle_rx) = watch::channel(initial_h2_idle);
            let (h1_deadline, mut h1_draining) = watch::channel(None);

            let site = Site {
                health,
                directory,
                membership,
                carrier,
                peer: peer.ip(),
                timeouts,
                h2_streams: h2_streams.clone(),
                h1_deadline,
            };

            let mut builder = hyper_util::server::conn::auto::Builder::new(StreamExecutor {
                h2_streams,
                active_streams: active_h2_streams,
                idle_tx: h2_idle_tx,
                idle_timeout: h2_idle_timeout,
                small_drain: timeouts.small_drain,
            });
            builder
                .http1()
                .timer(TokioTimer::new())
                .header_read_timeout(timeouts.headers);
            builder
                .http2()
                .timer(TokioTimer::new())
                .keep_alive_interval(H2_KEEPALIVE_INTERVAL)
                .keep_alive_timeout(H2_KEEPALIVE_TIMEOUT)
                .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS)
                .initial_stream_window_size(H2_INITIAL_STREAM_WINDOW)
                .initial_connection_window_size(H2_INITIAL_CONN_WINDOW)
                .max_send_buf_size(H2_MAX_SEND_BUF_SIZE);

            // Pin protocol strictly to negotiated ALPN so a non-h2 client cannot smuggle an H2
            // preface to bypass H2_IDLE_TIMEOUT or stall ReadVersion before header_read_timeout.
            let builder = if is_h2 {
                builder.http2_only()
            } else {
                builder.http1_only()
            };

            let connection = builder.serve_connection(TokioIo::new(stream), site);
            tokio::pin!(connection);
            let mut shutting_down = *conn_shutdown.borrow_and_update();
            if shutting_down {
                connection.as_mut().graceful_shutdown();
            }
            loop {
                let h1_deadline = *h1_draining.borrow_and_update();
                let h2_idle_deadline = *h2_idle_rx.borrow_and_update();

                let h1_expired = async {
                    match h1_deadline {
                        Some(at) => sleep_until(at).await,
                        None => std::future::pending().await,
                    }
                };
                let h2_idle_expired = async {
                    match h2_idle_deadline {
                        Some(at) => sleep_until(at).await,
                        None => std::future::pending().await,
                    }
                };

                tokio::select! {
                    biased;
                    _ = &mut connection => return,
                    Ok(()) = conn_shutdown.changed(), if !shutting_down => {
                        shutting_down = true;
                        connection.as_mut().graceful_shutdown();
                    }
                    Ok(()) = h1_draining.changed() => {}
                    Ok(()) = h2_idle_rx.changed() => {}
                    _ = h1_expired => {
                        if h1_draining.borrow_and_update().is_some_and(|at| Instant::now() >= at) {
                            return;
                        }
                    }
                    _ = h2_idle_expired => {
                        if h2_idle_rx.borrow_and_update().is_some_and(|at| Instant::now() >= at) {
                            connection.as_mut().graceful_shutdown();
                            let _ = timeout(H2_GRACEFUL_CLOSE_WAIT, &mut connection).await;
                            return;
                        }
                    }
                }
            }
        });
    }

    // Stop accepting new connections and initiate graceful drain across HTTPS and HTTP tasks.
    drop(https);
    let _ = shutdown_tx.send(true);

    let _ = timeout(SHUTDOWN_DRAIN, async {
        if let Some(task) = http_task.as_mut() {
            let _ = task.await;
        }
        while conn_tasks.join_next().await.is_some() {}
    })
    .await;

    if let Some(task) = http_task {
        task.abort();
    }
    if let Some(task) = acme_task {
        task.abort();
    }
    conn_tasks.abort_all();
    while conn_tasks.join_next().await.is_some() {}

    // Abort background maintainers and run final SQLite WAL checkpoints on both planes.
    if let Some(membership) = membership_service {
        membership.shutdown().await;
    }
    if let Some(carrier) = carrier_service {
        carrier.shutdown().await;
    }

    Ok(())
}

struct ActiveH2StreamGuard {
    active_streams: Arc<Mutex<usize>>,
    idle_tx: watch::Sender<Option<Instant>>,
    idle_timeout: Duration,
}

impl Drop for ActiveH2StreamGuard {
    fn drop(&mut self) {
        let mut active = self.active_streams.lock().unwrap();
        *active = active.saturating_sub(1);
        if *active == 0 {
            self.idle_tx
                .send_replace(Some(Instant::now() + self.idle_timeout));
        }
    }
}

/// Per-stream executor for HTTP/2 connections. Races each individual H2 stream future against its
/// own `StreamBody` drain/chunk-stall deadline so a stalled stream resets ONLY itself (`RST_STREAM`)
/// and drops its [`Admission`] guard immediately without affecting sibling streams, and tracks
/// active stream count for the H2 idle connection timeout.
#[derive(Clone)]
struct StreamExecutor {
    h2_streams: Arc<Mutex<VecDeque<watch::Receiver<Option<Instant>>>>>,
    active_streams: Arc<Mutex<usize>>,
    idle_tx: watch::Sender<Option<Instant>>,
    idle_timeout: Duration,
    small_drain: Duration,
}

impl<F> hyper::rt::Executor<F> for StreamExecutor
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, fut: F) {
        {
            let mut active = self.active_streams.lock().unwrap();
            *active += 1;
            if *active == 1 {
                self.idle_tx.send_replace(None);
            }
        }
        let guard = ActiveH2StreamGuard {
            active_streams: self.active_streams.clone(),
            idle_tx: self.idle_tx.clone(),
            idle_timeout: self.idle_timeout,
        };
        let small_drain = self.small_drain;
        let rx = self.h2_streams.lock().unwrap().pop_front();
        match rx {
            Some(mut rx) => {
                tokio::spawn(async move {
                    let _guard = guard;
                    tokio::pin!(fut);
                    loop {
                        let deadline = *rx.borrow_and_update();
                        let expired = async {
                            match deadline {
                                Some(at) => sleep_until(at).await,
                                None => std::future::pending().await,
                            }
                        };
                        tokio::select! {
                            biased;
                            _ = &mut fut => return,
                            _ = expired => return,
                            changed = rx.changed() => {
                                if changed.is_err() {
                                    let _ = timeout(small_drain, &mut fut).await;
                                    return;
                                }
                            }
                        }
                    }
                });
            }
            None => {
                tokio::spawn(async move {
                    let _guard = guard;
                    let _ = timeout(small_drain, fut).await;
                });
            }
        }
    }
}

/// A TCP listener on every address, IPv4 and IPv6: a bare `[::]` takes IPv4 too on Linux, but not on Windows.
fn listen_all(port: u16) -> Result<TcpListener> {
    let socket = Socket::new(Domain::IPV6, Type::STREAM, None)?;
    socket.set_only_v6(false)?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)).into())?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    Ok(TcpListener::from_std(socket.into())?)
}

fn respond(status: StatusCode) -> http::response::Builder {
    Response::builder().status(status)
}

fn json(
    bytes: impl Into<Bytes>,
    small_drain: Duration,
    deadline_tx: watch::Sender<Option<Instant>>,
) -> http::Result<Response<BoxBody>> {
    respond(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(bounded_body_with(bytes, small_drain, deadline_tx))
}

/// Port 80: redirects all requests to HTTPS with `301 Moved Permanently`, one request per connection.
async fn redirect(
    listener: TcpListener,
    base: String,
    max_connections: usize,
    max_connections_per_ip: usize,
    handshake_timeout: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let conn_sem = Arc::new(Semaphore::new(max_connections.max(1)));
    let ip_limiter = IpConnLimiter::new(max_connections_per_ip, max_connections.max(1));
    let mut tasks = JoinSet::new();
    loop {
        let (tcp, peer) = tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
            res = listener.accept() => match res {
                Ok(pair) => pair,
                Err(_) => {
                    sleep(ACCEPT).await;
                    continue;
                }
            },
        };
        let Ok(conn_permit) = conn_sem.clone().try_acquire_owned() else {
            drop(tcp);
            continue;
        };
        let Some(ip_guard) = ip_limiter.try_acquire(peer.ip()) else {
            drop(conn_permit);
            drop(tcp);
            continue;
        };
        let base = base.clone();
        tasks.spawn(async move {
            let _conn_permit = conn_permit;
            let _ip_guard = ip_guard;
            let service = service_fn(move |req: Request<Incoming>| {
                let path = req.uri().path_and_query().map_or("/", |p| p.as_str());
                let res = respond(StatusCode::MOVED_PERMANENTLY)
                    .header(header::LOCATION, format!("{base}{path}"))
                    .body(full_body(""));
                std::future::ready(res)
            });
            let _ = timeout(
                handshake_timeout,
                hyper::server::conn::http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(handshake_timeout)
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(tcp), service),
            )
            .await;
        });
    }
    drop(listener);
    while tasks.join_next().await.is_some() {}
}

struct Site {
    health: Bytes,
    directory: Option<Bytes>,
    membership: Option<Service>,
    carrier: Option<CarrierService>,
    peer: IpAddr,
    timeouts: ServeTimeouts,
    h2_streams: Arc<Mutex<VecDeque<watch::Receiver<Option<Instant>>>>>,
    h1_deadline: watch::Sender<Option<Instant>>,
}

/// Membership requests (Plane 1). Requests with `Origin` are refused (`403`).
async fn answer_membership(
    route: Option<Route>,
    service: Service,
    peer: IpAddr,
    timeouts: ServeTimeouts,
    deadline_tx: watch::Sender<Option<Instant>>,
    req: Request<Incoming>,
) -> http::Result<Response<BoxBody>> {
    if req.headers().contains_key(header::ORIGIN) {
        return respond(StatusCode::FORBIDDEN).body(full_body(""));
    }
    match (req.method(), route) {
        (_, None) => respond(StatusCode::NOT_FOUND).body(bounded_body_with(
            "not found",
            timeouts.small_drain,
            deadline_tx,
        )),
        (&Method::POST, Some(route)) => {
            if !service.fits(peer, route) {
                return respond(StatusCode::TOO_MANY_REQUESTS).body(full_body(""));
            }
            let hint = req.body().size_hint();
            if hint.lower() > MAX_BODY as u64 {
                service.charge_aborted(peer, route);
                return respond(StatusCode::PAYLOAD_TOO_LARGE).body(full_body(""));
            }
            let initial = if matches!(route, Route::Append) {
                // Keep a 4 KiB floor on Append so a committed Append's small signed Head response
                // can never fail post-commit resize with 503 (L2).
                MEMBERSHIP_INITIAL_ADMIT
            } else {
                hint.upper()
                    .map_or(MEMBERSHIP_INITIAL_ADMIT, |upper| {
                        MEMBERSHIP_INITIAL_ADMIT.min(upper as usize)
                    })
            };
            let Some(mut admission) = service.admit(peer, route, initial) else {
                return respond(StatusCode::SERVICE_UNAVAILABLE).body(full_body(""));
            };
            let body = match read_limited_body(
                req.into_body(),
                MAX_BODY,
                timeouts.body,
                BODY_CHUNK_STALL.min(timeouts.body),
                BODY_RATE_GRACE.min(timeouts.body),
                BODY_MIN_BYTES_PER_SEC,
                if matches!(route, Route::Append) {
                    Some((&mut admission, MEMBERSHIP_INITIAL_ADMIT))
                } else {
                    Some((&mut admission, 0))
                },
            )
            .await
            {
                Ok(bytes) => bytes,
                Err(ReadError::Overloaded) => {
                    return respond(StatusCode::SERVICE_UNAVAILABLE).body(full_body(""));
                }
                Err(err) => {
                    service.charge_aborted(peer, route);
                    return respond(err.into()).body(full_body(""));
                }
            };
            let answer = match service.post(route, &admission, &body).await {
                Ok(answer) => answer,
                Err(_) => return respond(StatusCode::INTERNAL_SERVER_ERROR).body(full_body("")),
            };
            drop(body);
            if matches!(route, Route::Append) {
                let _ = admission.try_resize(answer.len() as u64);
            } else if admission.try_resize(answer.len() as u64).is_err() {
                return respond(StatusCode::SERVICE_UNAVAILABLE).body(full_body(""));
            }
            respond(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "no-store")
                .body(StreamBody::boxed(
                    Bytes::from(answer),
                    timeouts.drain,
                    timeouts.drain,
                    Some(DrainRate {
                        grace: DRAIN_RATE_GRACE.min(timeouts.drain),
                        min_bytes_per_sec: DRAIN_MIN_BYTES_PER_SEC,
                    }),
                    Some(admission),
                    deadline_tx,
                ))
        }
        _ => respond(StatusCode::METHOD_NOT_ALLOWED)
            .header(header::ALLOW, "POST")
            .body(full_body("")),
    }
}

type Answer = Pin<Box<dyn Future<Output = Result<Response<BoxBody>, BoxError>> + Send>>;

impl HyperService<Request<Incoming>> for Site {
    type Response = Response<BoxBody>;
    type Error = BoxError;
    type Future = Answer;

    fn call(&self, req: Request<Incoming>) -> Answer {
        let deadline_tx = if req.version() == Version::HTTP_2 {
            let (tx, rx) = watch::channel(None);
            self.h2_streams.lock().unwrap().push_back(rx);
            tx
        } else {
            self.h1_deadline.clone()
        };

        // Never return 2xx to CONNECT so Hyper's H2 `execute_upgrade` path is unreachable and
        // `h2_streams` stays strictly 1:1 with `execute_h2stream`.
        if req.method() == Method::CONNECT {
            return Box::pin(std::future::ready(
                respond(StatusCode::METHOD_NOT_ALLOWED)
                    .body(full_body(""))
                    .map_err(Into::into),
            ));
        }

        let path = req.uri().path();
        let timeouts = self.timeouts;
        if path.starts_with("/membership/") {
            let Some(service) = self.membership.clone() else {
                return Box::pin(std::future::ready(
                    respond(StatusCode::NOT_FOUND)
                        .body(bounded_body_with(
                            "not found",
                            timeouts.small_drain,
                            deadline_tx,
                        ))
                        .map_err(Into::into),
                ));
            };
            let route = Route::parse(path);
            let peer = self.peer;
            return Box::pin(async move {
                answer_membership(route, service, peer, timeouts, deadline_tx, req)
                    .await
                    .map_err(Into::into)
            });
        }
        if path.starts_with("/sf/1/") {
            let Some(carrier) = self.carrier.clone() else {
                return Box::pin(std::future::ready(
                    respond(StatusCode::NOT_FOUND)
                        .body(bounded_body_with(
                            "not found",
                            timeouts.small_drain,
                            deadline_tx,
                        ))
                        .map_err(Into::into),
                ));
            };
            let peer = self.peer;
            return Box::pin(async move {
                carrier
                    .handle(peer, req, deadline_tx)
                    .await
                    .map_err(Into::into)
            });
        }
        match path {
            "/ping" | "/.well-known/letmeknow.json" | "/health"
                if !matches!(*req.method(), Method::GET | Method::HEAD) =>
            {
                Box::pin(std::future::ready(
                    respond(StatusCode::METHOD_NOT_ALLOWED)
                        .header(header::ALLOW, "GET, HEAD")
                        .body(full_body(""))
                        .map_err(Into::into),
                ))
            }
            "/ping" => Box::pin(std::future::ready(
                respond(StatusCode::OK)
                    .body(full_body(""))
                    .map_err(Into::into),
            )),
            "/.well-known/letmeknow.json" => match self.directory.clone() {
                Some(dir) => Box::pin(std::future::ready(
                    json(dir, timeouts.small_drain, deadline_tx).map_err(Into::into),
                )),
                None => Box::pin(std::future::ready(
                    respond(StatusCode::NOT_FOUND)
                        .body(bounded_body_with(
                            "not found",
                            timeouts.small_drain,
                            deadline_tx,
                        ))
                        .map_err(Into::into),
                )),
            },
            "/health" => Box::pin(std::future::ready(
                json(self.health.clone(), timeouts.small_drain, deadline_tx).map_err(Into::into),
            )),
            _ => Box::pin(std::future::ready(
                respond(StatusCode::NOT_FOUND)
                    .body(bounded_body_with(
                        "not found",
                        timeouts.small_drain,
                        deadline_tx,
                    ))
                    .map_err(Into::into),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serve_config_defaults_match_production_timeouts() {
        let cfg = ServeConfig::new("relay.example", "/tmp/state");
        assert_eq!(cfg.handshake_timeout, HANDSHAKE);
        assert_eq!(cfg.headers_timeout, HEADERS);
        assert_eq!(cfg.body_timeout, BODY);
        assert_eq!(cfg.drain_timeout, DRAIN);
        assert_eq!(cfg.small_drain_timeout, SMALL_DRAIN);
        assert_eq!(cfg.h2_idle_timeout, H2_IDLE_TIMEOUT);
        assert!(!cfg.fast_sqlite_for_test);
    }
}
