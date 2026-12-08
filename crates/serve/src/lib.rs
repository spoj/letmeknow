//! `letmeknow serve`: dual-plane HTTPS (HTTP/2 + HTTP/1.1) membership authority (Plane 1) and
//! blind store-and-forward carrier (Plane 2).

pub mod carrier;

use std::{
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
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::{
    body::{Body, Bytes, Frame, Incoming, SizeHint},
    service::{Service as HyperService, service_fn},
};
use hyper_util::rt::{TokioIo, TokioTimer};
use lmk_membership::{
    quota::InFlightGate,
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
    sync::watch,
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
/// Minimum in-flight byte floor on `Route::Append` so small post-commit `Head` responses fit.
const MEMBERSHIP_INITIAL_ADMIT: usize = 4 << 10;
/// Maximum time a Plane 1 membership response may take to drain per stream.
const DRAIN: Duration = Duration::from_secs(30);
/// Maximum time a small response or non-streaming H2 stream may take to drain.
const SMALL_DRAIN: Duration = Duration::from_secs(15);
/// Maximum time active connections are allowed to drain during graceful shutdown.
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(5);
/// Maximum concurrent TCP connections on the port 80 HTTP redirect listener.
const HTTP_MAX_CONNECTIONS: usize = 256;
/// Default HTTP/2 idle timeout with 0 active streams before graceful close.
pub const H2_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// Default global concurrent TLS connection limit.
pub const MAX_CONNECTIONS_DEFAULT: usize = 4_096;
/// Default per-IP (or IPv6 `/48`) concurrent TLS connection limit.
pub const MAX_CONNECTIONS_PER_IP_DEFAULT: usize = 64;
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

#[derive(Clone)]
struct StreamDeadline {
    tx: watch::Sender<Option<Instant>>,
    is_h2: bool,
    small_drain: Duration,
}

tokio::task_local! {
    static STREAM_DEADLINE: StreamDeadline;
}

pub(crate) fn clear_stream_deadline() {
    let _ = STREAM_DEADLINE.try_with(|d| {
        d.tx.send_replace(None);
    });
}

pub(crate) fn arm_h2_small_drain() {
    let _ = STREAM_DEADLINE.try_with(|d| {
        if d.is_h2 {
            d.tx.send_replace(Some(Instant::now() + d.small_drain));
        }
    });
}

pub(crate) fn full_body(bytes: impl Into<Bytes>) -> BoxBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

pub(crate) enum ReadError {
    Timeout,
    TooLarge,
    Other,
}

impl From<ReadError> for StatusCode {
    fn from(err: ReadError) -> Self {
        match err {
            ReadError::Timeout => StatusCode::REQUEST_TIMEOUT,
            ReadError::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            ReadError::Other => StatusCode::BAD_REQUEST,
        }
    }
}

/// Reads a bounded HTTP request body enforcing total timeout and per-chunk stall timeout.
pub(crate) async fn read_limited_body<B>(
    mut body: B,
    max_bytes: usize,
    total_timeout: Duration,
    chunk_stall: Duration,
) -> std::result::Result<Bytes, ReadError>
where
    B: Body<Data = Bytes> + Unpin,
{
    let started = Instant::now();
    let total_deadline = started + total_timeout;
    let mut chunk_deadline = started + chunk_stall;
    let mut chunks: Vec<Bytes> = Vec::new();
    let mut bytes_read: usize = 0;

    loop {
        let frame =
            match tokio::time::timeout_at(total_deadline.min(chunk_deadline), body.frame()).await {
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
            chunks.push(data);
            chunk_deadline = Instant::now() + chunk_stall;
        }
        if Instant::now() >= total_deadline {
            return Err(ReadError::Timeout);
        }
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

#[derive(Debug)]
struct StreamTimedOut;

impl fmt::Display for StreamTimedOut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("response stream timed out")
    }
}

impl std::error::Error for StreamTimedOut {}

/// Per-stream timeout-enforcing response body holding its in-flight [`Admission`] guard until drop.
///
/// Enforces total drain and per-chunk stall deadlines inside [`Body::poll_frame`] and publishes
/// the active deadline to the task-local [`STREAM_DEADLINE`] channel so stalled HTTP/2 streams
/// reset individually (`RST_STREAM`) even while blocked on zero receive window.
pub(crate) struct StreamBody {
    data: Bytes,
    total_deadline: Pin<Box<Sleep>>,
    chunk_stall: Duration,
    step_deadline: Pin<Box<Sleep>>,
    deadline_tx: Option<watch::Sender<Option<Instant>>>,
    _admission: Option<Admission>,
}

impl StreamBody {
    pub(crate) fn boxed(
        data: Bytes,
        total_timeout: Duration,
        chunk_stall: Duration,
        admission: Option<Admission>,
    ) -> BoxBody {
        let now = Instant::now();
        let total_at = now + total_timeout;
        let step_at = (now + chunk_stall).min(total_at);
        let deadline_tx = STREAM_DEADLINE.try_with(|d| d.tx.clone()).ok();
        if let Some(tx) = &deadline_tx {
            tx.send_replace(Some(step_at));
        }
        StreamBody {
            data,
            total_deadline: Box::pin(sleep_until(total_at)),
            chunk_stall,
            step_deadline: Box::pin(sleep_until(step_at)),
            deadline_tx,
            _admission: admission,
        }
        .boxed()
    }
}

impl Drop for StreamBody {
    fn drop(&mut self) {
        if let Some(tx) = &self.deadline_tx {
            tx.send_replace(None);
        }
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

        let n = self.data.len().min(CHUNK);
        let chunk = self.data.split_to(n);
        let next_at = (now + self.chunk_stall).min(self.total_deadline.deadline());
        self.step_deadline.as_mut().reset(next_at);
        if let Some(tx) = &self.deadline_tx {
            tx.send_replace(Some(next_at));
        }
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
    pub advertise_carrier: Option<String>,
    /// Maximum concurrent TCP/TLS connections across all clients (default `4096`).
    pub max_connections: usize,
    /// Maximum concurrent TCP/TLS connections per client IP or IPv6 `/48` (default `64`).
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
    /// Maximum time a small or non-streaming H2 response may take to drain (default `15 s`).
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

    // Critical side-effect ordering: open `membership.db` BEFORE `carrier.db`, ACME, or sockets.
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
                (Some(Service::new(store, policy)), Some(dir), Some(hex::encode(key_bytes)))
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
    let conn_gate = InFlightGate::with_requests_in_all(max_connections_per_ip, max_connections, 0, 0);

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
        let Some(conn_guard) = conn_gate.admit(peer.ip(), 0) else {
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
            let _conn_guard = conn_guard;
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
            };

            let mut builder = hyper_util::server::conn::auto::Builder::new(StreamExecutor {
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

            let builder = if is_h2 {
                builder.http2_only()
            } else {
                builder.http1_only()
            };

            let h1_scope = StreamDeadline {
                tx: h1_deadline,
                is_h2: false,
                small_drain: timeouts.small_drain,
            };
            STREAM_DEADLINE
                .scope(h1_scope, async move {
                    let connection = builder.serve_connection(TokioIo::new(stream), site);
                    tokio::pin!(connection);
                    let mut shutting_down = *conn_shutdown.borrow_and_update();
                    if shutting_down {
                        connection.as_mut().graceful_shutdown();
                    }
                    loop {
                        let h1_at = *h1_draining.borrow_and_update();
                        let h2_idle_at = *h2_idle_rx.borrow_and_update();

                        let h1_expired = async {
                            match h1_at {
                                Some(at) => sleep_until(at).await,
                                None => std::future::pending().await,
                            }
                        };
                        let h2_idle_expired = async {
                            match h2_idle_at {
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
                })
                .await;
        });
    }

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

/// Per-stream executor for HTTP/2 connections. Scopes a per-stream [`STREAM_DEADLINE`] channel
/// (initialized to `small_drain` for static responses, updated by [`StreamBody`] for chunk-stall
/// wakeups) so a stalled stream resets ONLY itself (`RST_STREAM`) and drops its [`Admission`].
#[derive(Clone)]
struct StreamExecutor {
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
        let (tx, mut rx) = watch::channel(Some(Instant::now() + small_drain));
        let scope = StreamDeadline {
            tx,
            is_h2: true,
            small_drain,
        };
        tokio::spawn(STREAM_DEADLINE.scope(scope, async move {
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
        }));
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

fn json(bytes: impl Into<Bytes>) -> http::Result<Response<BoxBody>> {
    respond(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(full_body(bytes))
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
    let conn_gate =
        InFlightGate::with_requests_in_all(max_connections_per_ip, max_connections.max(1), 0, 0);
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
        let Some(conn_guard) = conn_gate.admit(peer.ip(), 0) else {
            drop(tcp);
            continue;
        };
        let base = base.clone();
        tasks.spawn(async move {
            let _conn_guard = conn_guard;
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
}

/// Membership requests (Plane 1). Requests with `Origin` are refused (`403`).
async fn answer_membership(
    route: Option<Route>,
    service: Service,
    peer: IpAddr,
    timeouts: ServeTimeouts,
    req: Request<Incoming>,
) -> http::Result<Response<BoxBody>> {
    if req.headers().contains_key(header::ORIGIN) {
        return respond(StatusCode::FORBIDDEN).body(full_body(""));
    }
    match (req.method(), route) {
        (_, None) => respond(StatusCode::NOT_FOUND).body(full_body("not found")),
        (&Method::POST, Some(route)) => {
            if !service.fits(peer, route) {
                return respond(StatusCode::TOO_MANY_REQUESTS).body(full_body(""));
            }
            let hint = req.body().size_hint();
            if hint.lower() > MAX_BODY as u64 {
                service.charge_aborted(peer, route);
                return respond(StatusCode::PAYLOAD_TOO_LARGE).body(full_body(""));
            }
            let req_bytes = hint
                .upper()
                .map_or(MAX_BODY, |upper| (upper as usize).min(MAX_BODY));
            let reserve = if matches!(route, Route::Append) {
                // Keep a 4 KiB floor on Append so a committed Append's small signed Head response
                // can never fail post-commit resize with 503.
                req_bytes.max(MEMBERSHIP_INITIAL_ADMIT)
            } else {
                req_bytes
            };
            let Some(mut admission) = service.admit(peer, route, reserve) else {
                return respond(StatusCode::SERVICE_UNAVAILABLE).body(full_body(""));
            };
            clear_stream_deadline();
            let body = match read_limited_body(
                req.into_body(),
                MAX_BODY,
                timeouts.body,
                BODY_CHUNK_STALL.min(timeouts.body),
            )
            .await
            {
                Ok(bytes) => bytes,
                Err(err) => {
                    service.charge_aborted(peer, route);
                    arm_h2_small_drain();
                    return respond(err.into()).body(full_body(""));
                }
            };
            let answer = match service.post(route, &admission, &body).await {
                Ok(answer) => answer,
                Err(_) => {
                    arm_h2_small_drain();
                    return respond(StatusCode::INTERNAL_SERVER_ERROR).body(full_body(""));
                }
            };
            drop(body);
            if matches!(route, Route::Append) {
                let _ = admission.try_resize(answer.len() as u64);
            } else if admission.try_resize(answer.len() as u64).is_err() {
                arm_h2_small_drain();
                return respond(StatusCode::SERVICE_UNAVAILABLE).body(full_body(""));
            }
            respond(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "no-store")
                .body(StreamBody::boxed(
                    Bytes::from(answer),
                    timeouts.drain,
                    timeouts.drain,
                    Some(admission),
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
        let path = req.uri().path();
        let timeouts = self.timeouts;
        if path.starts_with("/membership/") {
            let Some(service) = self.membership.clone() else {
                return Box::pin(std::future::ready(
                    respond(StatusCode::NOT_FOUND)
                        .body(full_body("not found"))
                        .map_err(Into::into),
                ));
            };
            let route = Route::parse(path);
            let peer = self.peer;
            return Box::pin(async move {
                answer_membership(route, service, peer, timeouts, req)
                    .await
                    .map_err(Into::into)
            });
        }
        if path.starts_with("/sf/1/") {
            let Some(carrier) = self.carrier.clone() else {
                return Box::pin(std::future::ready(
                    respond(StatusCode::NOT_FOUND)
                        .body(full_body("not found"))
                        .map_err(Into::into),
                ));
            };
            let peer = self.peer;
            return Box::pin(async move {
                carrier.handle(peer, req).await.map_err(Into::into)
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
                Some(dir) => Box::pin(std::future::ready(json(dir).map_err(Into::into))),
                None => Box::pin(std::future::ready(
                    respond(StatusCode::NOT_FOUND)
                        .body(full_body("not found"))
                        .map_err(Into::into),
                )),
            },
            "/health" => Box::pin(std::future::ready(
                json(self.health.clone()).map_err(Into::into),
            )),
            _ => Box::pin(std::future::ready(
                respond(StatusCode::NOT_FOUND)
                    .body(full_body("not found"))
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
        assert_eq!(cfg.max_connections_per_ip, 64);
        assert!(!cfg.fast_sqlite_for_test);
    }
}
