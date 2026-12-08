//! In-process dual-plane `letmeknow serve` test harness with self-signed TLS certificates.
//!
//! Runs the real `lmk-serve` HTTPS (HTTP/2 + HTTP/1.1) server on an ephemeral reserved port,
//! supporting dual-plane (Plane 1 membership + Plane 2 S&F carrier), carrier-only, and
//! membership-only split-host topologies.

use std::{
    collections::{BTreeMap, HashSet},
    future::Future,
    net::{Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use lmk_carrier::{
    EgressPolicy, HttpMailboxCarrier, build_http_client, build_tls_config, https_post_bounded,
};
use lmk_membership::{
    client::{Post, Resolve, ResolvedDirectory, answered},
    service::Policy,
    store::{DAY_MS, Store},
};
use lmk_proto::{
    clock::now,
    directory::Directory,
    group::Service,
};
use lmk_serve::{CarrierPolicy, Certificate, ServeConfig};
use tokio::task::JoinHandle;

/// Maximum time [`TestBackendBuilder::start`] waits for `lmk_serve` to bind and listen.
const START_TIMEOUT: Duration = Duration::from_secs(30);

/// Monotonic counter so non-shared self-signed test certificates have distinct issuer CommonNames.
static CERT_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Process-wide shared self-signed TLS cert+key for `"localhost"`, avoiding repeated `rcgen` keygen.
static LOCALHOST_CERT: OnceLock<(String, String)> = OnceLock::new();

/// Returns a process-wide cached `(cert_pem, key_pem)` pair for `"localhost"`.
pub fn shared_localhost_cert() -> &'static (String, String) {
    LOCALHOST_CERT.get_or_init(|| {
        generate_self_signed("localhost").expect("generating shared localhost test certificate")
    })
}

/// The file whose lock reserves a port among test processes. The files stay: unlinking one would let another process
/// lock a different file for the same port.
fn reservation(port: &str) -> std::fs::File {
    let dir = std::env::temp_dir().join("lmk-test-ports");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(port))
        .unwrap()
}

/// A port free for TCP on `[::]` (below the ephemeral range), reserved until this process exits:
/// its file's lock keeps other test processes from choosing it before the service binds it.
pub fn free_port() -> u16 {
    static TAKEN: Mutex<Vec<std::fs::File>> = Mutex::new(Vec::new());
    loop {
        let port = rand::random_range(1024..32768);
        let reservation = reservation(&port.to_string());
        match reservation.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => continue,
            Err(std::fs::TryLockError::Error(error)) => panic!("{error}"),
        }
        if std::net::TcpListener::bind((Ipv6Addr::UNSPECIFIED, port)).is_ok() {
            TAKEN.lock().unwrap().push(reservation);
            return port;
        }
    }
}

/// In-memory directory table used by [`publish`], [`withdraw`], and [`resolve`].
static DIRECTORIES: Mutex<BTreeMap<String, Directory>> = Mutex::new(BTreeMap::new());

/// Publishes the directory a domain answers with in [`resolve`].
pub fn publish(domain: &str, directory: Directory) {
    DIRECTORIES.lock().unwrap().insert(domain.into(), directory);
}

/// Removes a domain from [`resolve`] so lookups fail as if it were unreachable.
pub fn withdraw(domain: &str) {
    DIRECTORIES.lock().unwrap().remove(domain);
}

/// Resolves domains from the in-memory table populated by [`publish`] and [`TestBackend`].
pub fn resolve() -> Resolve {
    Arc::new(
        |domain: String| -> Pin<Box<dyn Future<Output = Result<ResolvedDirectory>> + Send>> {
            let found = DIRECTORIES.lock().unwrap().get(&domain).cloned();
            Box::pin(async move {
                found
                    .map(ResolvedDirectory::live)
                    .ok_or_else(|| anyhow::anyhow!("no directory for {domain}"))
            })
        },
    )
}

/// Membership policy that imposes no test-disrupting rate or concurrency limits.
pub fn unlimited_membership_policy() -> Policy {
    let big = 1 << 40;
    Policy {
        appends_per_minute: u32::MAX,
        append_bytes_per_day: big,
        reads_per_minute: u32::MAX,
        read_bytes_per_minute: big,
        new_logs_per_day: big,
        requests_at_once: 1 << 20,
        bytes_at_once: big,
        bytes_at_once_in_all: big,
        ..Policy::default()
    }
}

/// Carrier policy that imposes no test-disrupting rate, concurrency, or free-space limits,
/// running in SQLite `:memory:` (`ram_only: true`) for fast zero-fsync test execution.
pub fn unlimited_carrier_policy() -> CarrierPolicy {
    let big = 1 << 40;
    CarrierPolicy {
        ram_only: true,
        min_free: Some(0),
        bytes_at_once: big,
        bytes_at_once_in_all: big,
        requests_at_once: 1 << 16,
        watches_total: 1 << 16,
        watches_per_source: 1 << 16,
        watches_per_minute: u32::MAX,
        put_bytes_per_day: big,
        put_bytes_per_hour: big,
        puts_per_minute: u32::MAX,
        pulls_per_minute: u32::MAX,
        pull_bytes_per_minute: big,
        new_tags_per_day: big,
        max_source_bytes: Some(0),
        ..CarrierPolicy::default()
    }
}

/// Concatenates the unique PEM-encoded CA certificates of all given `backends`.
pub fn combined_ca_pem(backends: &[&TestBackend]) -> String {
    let mut seen = HashSet::new();
    let mut out = String::new();
    for backend in backends {
        if seen.insert(backend.ca_pem()) {
            out.push_str(backend.ca_pem());
            if !out.ends_with('\n') {
                out.push('\n');
            }
        }
    }
    out
}

/// Builds a `rustls::ClientConfig` trusting all `backends`' CA certificates (plus `webpki-roots`).
pub fn tls_config_trusting(backends: &[&TestBackend]) -> rustls::ClientConfig {
    let pem = combined_ca_pem(backends);
    let extra = (!pem.is_empty()).then_some(pem.as_bytes());
    build_tls_config(extra).expect("valid test CA PEM bundle")
}

/// Builds a `reqwest::Client` via [`lmk_carrier::build_http_client`] with
/// [`EgressPolicy::AllowLoopback`] trusting all `backends`' CA certificates.
pub fn http_client_trusting(backends: &[&TestBackend]) -> reqwest::Client {
    build_http_client(tls_config_trusting(backends), EgressPolicy::AllowLoopback, None)
        .expect("building test HTTP client")
}

fn https(http: reqwest::Client) -> Post {
    Arc::new(move |domain: String, route: &'static str, body: Vec<u8>| -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send>> {
        let http = http.clone();
        Box::pin(async move {
            let (status, reply) = https_post_bounded(
                &http,
                &format!("https://{domain}{route}"),
                body,
                Duration::from_secs(30),
                lmk_proto::membership::MAX_BODY,
                || format!("the membership service at {domain} sent more than a reply may be"),
            )
            .await?;
            answered(&domain, status, reply)
        })
    })
}

/// Builds an [`lmk_membership::client::Post`] trusting all `backends`' CA certificates.
pub fn post_trusting(backends: &[&TestBackend]) -> Post {
    https(http_client_trusting(backends))
}

fn generate_self_signed(host: &str) -> Result<(String, String)> {
    let mut params = rcgen::CertificateParams::new(vec![host.to_owned()])?;
    let id = CERT_COUNTER.fetch_add(1, Ordering::Relaxed);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, format!("lmk-test-{id}"));
    let signing_key = rcgen::KeyPair::generate()?;
    let cert = params.self_signed(&signing_key)?;
    Ok((cert.pem(), signing_key.serialize_pem()))
}

/// Builder for a [`TestBackend`] running the real `lmk_serve::serve` server.
#[derive(Debug, Clone)]
pub struct TestBackendBuilder {
    host: String,
    port: Option<u16>,
    membership: Option<Policy>,
    carrier: Option<CarrierPolicy>,
    advertise_carrier: Option<String>,
    state_dir: Option<PathBuf>,
    cert_key_pem: Option<(String, String)>,
}

impl Default for TestBackendBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl TestBackendBuilder {
    /// Creates a builder defaulting to dual-plane (`membership` + `carrier`) on `localhost:<free_port>`.
    pub fn new() -> Self {
        Self {
            host: "localhost".to_owned(),
            port: None,
            membership: Some(unlimited_membership_policy()),
            carrier: Some(unlimited_carrier_policy()),
            advertise_carrier: None,
            state_dir: None,
            cert_key_pem: None,
        }
    }

    /// Overrides the certificate SAN and server domain host (defaults to `"localhost"`).
    pub fn host(mut self, host: impl Into<String>) -> Self {
        self.host = host.into();
        self
    }

    /// Pins a specific HTTPS port instead of reserving a fresh one via [`free_port`].
    pub fn port(mut self, port: u16) -> Self {
        self.port = Some(port);
        self
    }

    /// Configures Plane 1 membership (`None` disables `/membership/*` and `/.well-known/letmeknow.json`).
    pub fn membership(mut self, policy: Option<Policy>) -> Self {
        self.membership = policy;
        self
    }

    /// Configures Plane 2 carrier (`None` disables `/sf/1/*`).
    pub fn carrier(mut self, policy: Option<CarrierPolicy>) -> Self {
        self.carrier = policy;
        self
    }

    /// Sets the explicit single carrier base URL advertised in `Directory.carriers`
    /// by `/.well-known/letmeknow.json`.
    pub fn advertise_carrier(mut self, url: Option<String>) -> Self {
        self.advertise_carrier = url;
        self
    }

    /// Uses a caller-provided state directory (fresh or previously initialized) instead of a fresh temp dir.
    pub fn state_dir(mut self, path: PathBuf) -> Self {
        self.state_dir = Some(path);
        self
    }

    /// Reuses the certificate and private key from `other` so clients trusting `other` also trust this backend.
    pub fn cert_from(mut self, other: &TestBackend) -> Self {
        self.cert_key_pem = Some((other.ca_pem.clone(), other.key_pem.clone()));
        self
    }

    /// Supplies explicit PEM-encoded certificate chain and private key.
    pub fn cert_pem(mut self, cert_pem: impl Into<String>, key_pem: impl Into<String>) -> Self {
        self.cert_key_pem = Some((cert_pem.into(), key_pem.into()));
        self
    }

    /// Initializes state as needed, spawns `lmk_serve::serve`, and waits until the HTTPS listener is ready.
    pub async fn start(self) -> Result<TestBackend> {
        ensure!(
            self.membership.is_some() || self.carrier.is_some(),
            "at least one of membership or carrier must be enabled"
        );

        let root = tempfile::Builder::new()
            .prefix("lmk-test-backend-")
            .tempdir()
            .context("creating TestBackend temp directory")?;

        let (ca_pem, key_pem) = match self.cert_key_pem {
            Some(pair) => pair,
            None if self.host == "localhost" => shared_localhost_cert().clone(),
            None => generate_self_signed(&self.host)?,
        };
        let ca_path = root.path().join("cert.pem");
        let key_path = root.path().join("key.pem");
        std::fs::write(&ca_path, &ca_pem).context("writing test cert.pem")?;
        std::fs::write(&key_path, &key_pem).context("writing test key.pem")?;

        let state_dir = self.state_dir.unwrap_or_else(|| root.path().join("state"));
        let port = self.port.unwrap_or_else(free_port);
        let retention_days = self.membership.as_ref().map(|p| p.retention_days);

        let mut config = ServeConfig::new(&self.host, &state_dir);
        config.https_port = port;
        config.http_port = None;
        config.certificate = Certificate::Files {
            chain: ca_path.clone(),
            key: key_path.clone(),
        };
        config.membership = self.membership;
        config.carrier = self.carrier;
        config.advertise_carrier = self.advertise_carrier;
        #[cfg(any(test, debug_assertions))]
        {
            config.fast_sqlite_for_test = true;
        }

        let domain = config.domain();
        let base_url = config.base_url();
        let advertised_carriers = config.advertised_carriers()?;

        let (service, directory) = if config.membership.is_some() {
            let svc = if state_dir.join("membership.ready").exists() {
                config.service()?
            } else {
                config.initialize()?
            };
            let Service::Serve { ref key, .. } = svc else {
                unreachable!("ServeConfig::service always returns Service::Serve");
            };
            let key_bytes: [u8; 32] = key
                .0
                .as_slice()
                .try_into()
                .expect("membership verifying key is 32 bytes");
            let dir = Directory {
                key: key_bytes,
                carriers: advertised_carriers,
            };
            (Some(svc), Some(dir))
        } else {
            std::fs::create_dir_all(&state_dir).context("creating carrier-only state directory")?;
            (None, None)
        };

        let task = tokio::spawn(lmk_serve::serve(config));
        let deadline = tokio::time::Instant::now() + START_TIMEOUT;
        loop {
            if task.is_finished() {
                match task.await {
                    Ok(Ok(())) => bail!("lmk_serve exited unexpectedly before listening on {port}"),
                    Ok(Err(err)) => return Err(err).context("lmk_serve failed to start"),
                    Err(join_err) => bail!("lmk_serve task panicked: {join_err}"),
                }
            }
            if tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .is_ok()
            {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                task.abort();
                bail!("timed out waiting for lmk_serve to listen on port {port}");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        if let Some(dir) = directory.as_ref() {
            publish(&domain, dir.clone());
        }

        Ok(TestBackend {
            domain,
            base_url,
            port,
            state_dir,
            ca_pem,
            ca_path,
            key_pem,
            key_path,
            service,
            directory,
            retention_days,
            task: Mutex::new(Some(task)),
            _root: root,
        })
    }
}

/// Running in-process `lmk_serve` test server (dual-plane, carrier-only, or membership-only).
///
/// Dropping `TestBackend` aborts the background server task and removes its entry from [`resolve`].
/// Call [`TestBackend::shutdown`] to await clean termination before checking closed-port behavior.
pub struct TestBackend {
    domain: String,
    base_url: String,
    port: u16,
    state_dir: PathBuf,
    ca_pem: String,
    ca_path: PathBuf,
    key_pem: String,
    key_path: PathBuf,
    service: Option<Service>,
    directory: Option<Directory>,
    retention_days: Option<u64>,
    task: Mutex<Option<JoinHandle<Result<()>>>>,
    _root: tempfile::TempDir,
}

impl TestBackend {
    /// Starts a dual-plane (membership + carrier) test backend on `localhost:<port>`.
    pub async fn start() -> Self {
        Self::builder()
            .start()
            .await
            .expect("starting dual-plane TestBackend")
    }

    /// Starts a carrier-only test backend (`membership = None`, `carrier = Some(...)`)
    /// for split-host and carrier-failover tests.
    pub async fn start_carrier_only() -> Self {
        Self::builder()
            .membership(None)
            .start()
            .await
            .expect("starting carrier-only TestBackend")
    }

    /// Starts a membership-only test backend (`membership = Some(...)`, `carrier = None`)
    /// advertising the optional external carrier base URL in `Directory.carriers`.
    pub async fn start_membership_only(advertise_carrier: Option<String>) -> Self {
        Self::builder()
            .carrier(None)
            .advertise_carrier(advertise_carrier)
            .start()
            .await
            .expect("starting membership-only TestBackend")
    }

    /// Returns a [`TestBackendBuilder`] for custom host, port, policies, state dir, or shared certs.
    pub fn builder() -> TestBackendBuilder {
        TestBackendBuilder::new()
    }

    /// The Plane 1 membership [`Service`] descriptor.
    ///
    /// # Panics
    /// Panics if membership is disabled on this backend (e.g. [`TestBackend::start_carrier_only`]).
    pub fn service(&self) -> Service {
        self.service
            .clone()
            .expect("membership role is disabled on this TestBackend")
    }

    /// The Plane 1 membership [`Service`] descriptor, or `None` for carrier-only backends.
    pub fn try_service(&self) -> Option<Service> {
        self.service.clone()
    }

    /// The [`Directory`] published at `/.well-known/letmeknow.json`, or `None` for carrier-only backends.
    pub fn directory(&self) -> Option<Directory> {
        self.directory.clone()
    }

    /// Canonical service domain (`<host>:<port>`, e.g. `localhost:12345`).
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// Canonical HTTPS base URL (`https://<domain>`).
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Canonical Plane 2 carrier base URL (`https://<domain>`).
    pub fn carrier_url(&self) -> &str {
        &self.base_url
    }

    /// Bound HTTPS port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Path to the `lmk_serve` state directory (`membership.db` / `carrier.db`).
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// PEM-encoded self-signed CA certificate trusted for this backend.
    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    /// Path on disk to the PEM-encoded CA certificate (directly usable as `LETMEKNOW_CA`).
    pub fn ca_path(&self) -> &Path {
        &self.ca_path
    }

    /// PEM-encoded private key matching [`Self::ca_pem`].
    pub fn key_pem(&self) -> &str {
        &self.key_pem
    }

    /// Path on disk to the PEM-encoded private key.
    pub fn key_path(&self) -> &Path {
        &self.key_path
    }

    /// Builds a `rustls::ClientConfig` trusting this backend's CA certificate (and `webpki-roots`).
    pub fn tls_config(&self) -> rustls::ClientConfig {
        build_tls_config(Some(self.ca_pem.as_bytes())).expect("valid test CA PEM")
    }

    /// Builds a `reqwest::Client` via [`lmk_carrier::build_http_client`] with
    /// [`EgressPolicy::AllowLoopback`] trusting this backend's CA certificate.
    pub fn http_client(&self) -> reqwest::Client {
        build_http_client(self.tls_config(), EgressPolicy::AllowLoopback, None)
            .expect("building test HTTP client")
    }

    /// Builds an [`HttpMailboxCarrier`] pointed at this backend using [`Self::http_client`].
    pub fn carrier(&self) -> HttpMailboxCarrier {
        self.carrier_with_client(self.http_client())
    }

    /// Builds an [`HttpMailboxCarrier`] pointed at this backend using a caller-supplied `reqwest::Client`.
    pub fn carrier_with_client(&self, client: reqwest::Client) -> HttpMailboxCarrier {
        HttpMailboxCarrier::new(client, self.carrier_url(), EgressPolicy::AllowLoopback)
            .expect("valid test carrier URL")
    }

    /// Builds an [`lmk_membership::client::Post`] using [`Self::http_client`].
    pub fn post(&self) -> Post {
        https(self.http_client())
    }

    /// Fetches `GET /health` from this backend and parses the JSON body.
    pub async fn health(&self) -> Result<serde_json::Value> {
        let resp = self
            .http_client()
            .get(format!("{}/health", self.base_url))
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .context("GET /health")?;
        ensure!(
            resp.status().is_success(),
            "GET /health returned HTTP {}",
            resp.status()
        );
        let bytes = resp.bytes().await.context("reading /health body")?;
        serde_json::from_slice(&bytes).context("parsing /health JSON")
    }

    /// Runs one bounded expiry pass on the Plane 1 membership store, matching
    /// `lmk_membership::service::Service::expire`.
    ///
    /// Returns `Ok(true)` if additional logs or entries remain to be reaped.
    pub fn expire_membership(&self) -> Result<bool> {
        let Some(retention_days) = self.retention_days else {
            bail!("membership role is disabled on this TestBackend");
        };
        #[cfg(any(test, debug_assertions))]
        let store = Store::open_fast_for_test(&self.state_dir)
            .context("opening membership store for expiry")?;
        #[cfg(not(any(test, debug_assertions)))]
        let store = Store::open(&self.state_dir).context("opening membership store for expiry")?;
        let before = now().saturating_sub(retention_days * DAY_MS);
        store.expire(before)
    }

    /// Stops the background `lmk_serve` server task and awaits its shutdown so the listener socket
    /// is closed before returning. Safe to call multiple times.
    pub async fn shutdown(&self) {
        let handle = self.task.lock().unwrap().take();
        if let Some(handle) = handle {
            if self.directory.is_some() {
                withdraw(&self.domain);
            }
            handle.abort();
            let _ = handle.await;
        }
    }
}

impl Drop for TestBackend {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.task.lock()
            && let Some(handle) = guard.take()
        {
            if self.directory.is_some() {
                withdraw(&self.domain);
            }
            handle.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lmk_carrier::{Cursor, EnvelopeCarrier, root_store_from_pem_path};
    use lmk_membership::{Frontier, client::ServeClient};
    use lmk_proto::{
        head,
        sf::{CarrierKeys, SF_KIND_HELD_INLINE, open_v1, seal_v1},
    };

    #[test]
    fn a_chosen_port_is_reserved_in_other_processes() {
        if let Ok(port) = std::env::var("LMK_TEST_RESERVED_PORT") {
            assert!(matches!(
                reservation(&port).try_lock(),
                Err(std::fs::TryLockError::WouldBlock)
            ));
            assert_ne!(free_port().to_string(), port);
            return;
        }
        let port = free_port();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::a_chosen_port_is_reserved_in_other_processes",
                "--nocapture",
            ])
            .env("LMK_TEST_RESERVED_PORT", port.to_string())
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{}{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn dual_plane_backend_serves_health_directory_membership_and_carrier() {
        let backend = TestBackend::start().await;

        // CA file exists and parses cleanly for LETMEKNOW_CA usage.
        let _roots = root_store_from_pem_path(Some(backend.ca_path())).unwrap();

        // /health reports both roles active.
        let health = backend.health().await.unwrap();
        assert_eq!(health["roles"]["membership"], true);
        assert_eq!(health["roles"]["carrier"], true);

        // /.well-known/letmeknow.json serves the Directory with carriers = [base_url].
        let dir_bytes = backend
            .http_client()
            .get(Directory::url(backend.domain()))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        let dir = Directory::parse(&dir_bytes).unwrap();
        assert_eq!(Some(dir.clone()), backend.directory());
        assert_eq!(dir.carriers, vec![backend.carrier_url().to_owned()]);
        let resolved = resolve()(backend.domain().to_owned()).await.unwrap();
        assert_eq!(resolved.dir, dir);
        assert_eq!(resolved.source, lmk_membership::client::DirectorySource::Live);

        // Plane 1 membership append + read over HTTPS.
        let svc = backend.service();
        let client = ServeClient::for_service(backend.post(), &svc, false).unwrap();
        let cap = [0x42u8; 32];
        let appended = client.append(&cap, &[b"hello-membership".to_vec()]).await.unwrap();
        assert_eq!(appended.head.length, 1);
        let Service::Serve { key, .. } = &svc else { unreachable!() };
        let key_arr: [u8; 32] = key.0.as_slice().try_into().unwrap();
        let anchor = Frontier::empty(key_arr, head::reference(&key_arr, &cap));
        let page = client.read(&cap, &anchor).await.unwrap();
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].0, b"hello-membership");

        // Plane 2 carrier put + watch + pull round-trip over HTTPS.
        let carrier = backend.carrier();
        let keys = CarrierKeys::from_ikm(&[0x11u8; 32]);
        let wire = seal_v1(
            &keys.tag,
            &keys.outer_aead_key,
            &keys.nonce_key,
            SF_KIND_HELD_INLINE,
            b"hello-carrier",
        )
        .unwrap();
        let epoch = carrier.put(&keys.tag, &keys.write_sk, wire).await.unwrap();
        assert!(epoch.is_some());

        let watched = carrier
            .watch(&[(keys.tag, Cursor::empty())], Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(watched.ready.len(), 1);
        assert_eq!(watched.ready[0].0, keys.tag);

        let pulled = carrier.pull(&keys.tag, &Cursor::empty(), 10).await.unwrap();
        assert_eq!(pulled.items.len(), 1);
        let (kind, plain) =
            open_v1(&keys.tag, &keys.outer_aead_key, &pulled.items[0].wire).unwrap();
        assert_eq!(kind, SF_KIND_HELD_INLINE);
        assert_eq!(plain, b"hello-carrier");

        // Shutdown closes the listener cleanly.
        let port = backend.port();
        backend.shutdown().await;
        assert!(tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.is_err());
        assert!(resolve()(backend.domain().to_owned()).await.is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn carrier_only_and_split_host_membership_backends() {
        let carrier1 = TestBackend::start_carrier_only().await;
        let carrier2 = TestBackend::start_carrier_only().await;

        assert!(carrier1.try_service().is_none());
        assert!(carrier1.directory().is_none());
        let h1 = carrier1.health().await.unwrap();
        assert_eq!(h1["roles"]["membership"], false);
        assert_eq!(h1["roles"]["carrier"], true);

        // Directory route is 404 on carrier-only backend.
        let wk = carrier1
            .http_client()
            .get(Directory::url(carrier1.domain()))
            .send()
            .await
            .unwrap();
        assert_eq!(wk.status().as_u16(), 404);

        // Split-host membership backend advertises an external carrier.
        let hub = TestBackend::start_membership_only(Some(carrier1.carrier_url().to_owned())).await;

        let hub_health = hub.health().await.unwrap();
        assert_eq!(hub_health["roles"]["membership"], true);
        assert_eq!(hub_health["roles"]["carrier"], false);
        assert_eq!(
            hub.directory().unwrap().carriers,
            vec![carrier1.carrier_url().to_owned()]
        );

        // Single HTTP client trusting all three backends works across all hosts.
        let multi = http_client_trusting(&[&hub, &carrier1, &carrier2]);
        for b in [&hub, &carrier1, &carrier2] {
            let status = multi
                .get(format!("{}/ping", b.base_url()))
                .send()
                .await
                .unwrap()
                .status();
            assert_eq!(status.as_u16(), 200);
        }

        // Carrier route is 404 on membership-only backend.
        let sf_status = multi
            .post(format!("{}/sf/1/pull", hub.base_url()))
            .body("{}")
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(sf_status.as_u16(), 404);

        // Carrier-only backend serves PUT/PULL via shared client.
        let c1 = carrier1.carrier_with_client(multi);
        let keys = CarrierKeys::from_ikm(&[0x33u8; 32]);
        let wire = seal_v1(
            &keys.tag,
            &keys.outer_aead_key,
            &keys.nonce_key,
            SF_KIND_HELD_INLINE,
            b"split-host",
        )
        .unwrap();
        c1.put(&keys.tag, &keys.write_sk, wire).await.unwrap();
        let page = c1.pull(&keys.tag, &Cursor::empty(), 10).await.unwrap();
        assert_eq!(page.items.len(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn shared_cert_and_membership_expiry_work() {
        let a = TestBackend::start().await;
        let b = TestBackend::builder().cert_from(&a).start().await.unwrap();

        // Client trusting only `a` also trusts `b` because they share a certificate.
        let resp = a
            .http_client()
            .get(format!("{}/ping", b.base_url()))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);

        // Membership expiry helper succeeds cleanly on dual-plane backend and errors on carrier-only.
        assert!(!a.expire_membership().unwrap());
        let c = TestBackend::start_carrier_only().await;
        assert!(c.expire_membership().is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn dropping_shutdown_backend_preserves_restarted_directory_on_same_port() {
        let mut b = TestBackend::start().await;
        let port = b.port();
        let domain = b.domain().to_owned();
        let original_dir = b.directory().unwrap();
        assert_eq!(resolve()(domain.clone()).await.unwrap().dir, original_dir);

        b.shutdown().await;
        assert!(resolve()(domain.clone()).await.is_err());

        // Reassigning drops the shut-down `b` AFTER the restarted backend has published on `domain`.
        b = TestBackend::builder().port(port).start().await.unwrap();
        let restarted_dir = b.directory().unwrap();
        assert_ne!(restarted_dir.key, original_dir.key);
        assert_eq!(resolve()(domain.clone()).await.unwrap().dir, restarted_dir);

        b.shutdown().await;
        assert!(resolve()(domain).await.is_err());
    }
}
