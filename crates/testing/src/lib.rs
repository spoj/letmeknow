//! In-process dual-plane `letmeknow serve` test harness with self-signed TLS certificates.

use std::{
    collections::{BTreeMap, HashSet},
    future::Future,
    net::{Ipv4Addr, Ipv6Addr},
    pin::Pin,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use lmk_carrier::{EgressPolicy, build_http_client, build_tls_config, https_post_bounded};
use lmk_membership::{
    client::{Post, Resolve, ResolvedDirectory, answered},
    service::Policy,
};
use lmk_proto::{directory::Directory, group::Service};
use lmk_serve::{CarrierPolicy, Certificate, ServeConfig};
use tokio::task::JoinHandle;

const START_TIMEOUT: Duration = Duration::from_secs(30);

/// Process-wide shared self-signed TLS cert+key for `"localhost"`, avoiding repeated `rcgen` keygen.
fn shared_localhost_cert() -> &'static (String, String) {
    static CERT: OnceLock<(String, String)> = OnceLock::new();
    CERT.get_or_init(|| {
        let params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        let signing_key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&signing_key).unwrap();
        (cert.pem(), signing_key.serialize_pem())
    })
}

/// Lock file reserving a port across test processes (intentionally unremoved).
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

/// Reserves a free TCP port on `[::]` below the ephemeral range until this process exits.
pub fn free_port() -> u16 {
    static TAKEN: Mutex<Vec<std::fs::File>> = Mutex::new(Vec::new());
    loop {
        let port = rand::random_range(1024..32768);
        let file = reservation(&port.to_string());
        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => continue,
            Err(std::fs::TryLockError::Error(error)) => panic!("{error}"),
        }
        if std::net::TcpListener::bind((Ipv6Addr::UNSPECIFIED, port)).is_ok() {
            TAKEN.lock().unwrap().push(file);
            return port;
        }
    }
}

static DIRECTORIES: Mutex<BTreeMap<String, Directory>> = Mutex::new(BTreeMap::new());

/// Publishes the directory a domain answers with in [`resolve`].
pub fn publish(domain: &str, directory: Directory) {
    DIRECTORIES.lock().unwrap().insert(domain.into(), directory);
}

fn withdraw(domain: &str) {
    DIRECTORIES.lock().unwrap().remove(domain);
}

/// Resolves domains from the in-memory table populated by [`publish`] and [`TestBackend`].
pub fn resolve() -> Resolve {
    Arc::new(|domain: String| -> Pin<Box<dyn Future<Output = Result<ResolvedDirectory>> + Send>> {
        let found = DIRECTORIES.lock().unwrap().get(&domain).cloned();
        Box::pin(async move {
            found
                .map(ResolvedDirectory::live)
                .ok_or_else(|| anyhow::anyhow!("no directory for {domain}"))
        })
    })
}

fn unlimited_membership_policy() -> Policy {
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

fn unlimited_carrier_policy() -> CarrierPolicy {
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
        puts_per_minute: u32::MAX,
        pulls_per_minute: u32::MAX,
        pull_bytes_per_minute: big,
        new_tags_per_day: big,
        max_source_bytes: Some(0),
        ..CarrierPolicy::default()
    }
}

/// Builds a `rustls::ClientConfig` trusting all `backends`' CA certificates (plus `webpki-roots`).
pub fn tls_config_trusting(backends: &[&TestBackend]) -> rustls::ClientConfig {
    let mut seen = HashSet::new();
    let mut pem = String::new();
    for backend in backends {
        if seen.insert(backend.ca_pem()) {
            pem.push_str(backend.ca_pem());
            if !pem.ends_with('\n') {
                pem.push('\n');
            }
        }
    }
    let extra = (!pem.is_empty()).then_some(pem.as_bytes());
    build_tls_config(extra).expect("valid test CA PEM bundle")
}

/// Builds an [`lmk_membership::client::Post`] trusting all `backends`' CA certificates.
pub fn post_trusting(backends: &[&TestBackend]) -> Post {
    let http = build_http_client(tls_config_trusting(backends), EgressPolicy::AllowLoopback, None)
        .expect("building test HTTP client");
    Arc::new(move |domain: String, route: &'static str, body: Vec<u8>| {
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

/// Running in-process `lmk_serve` test server (dual-plane, carrier-only, or membership-only).
///
/// Dropping `TestBackend` aborts the background server task and removes its entry from [`resolve`].
pub struct TestBackend {
    domain: String,
    base_url: String,
    port: u16,
    ca_pem: String,
    service: Option<Service>,
    directory: Option<Directory>,
    task: Mutex<Option<JoinHandle<Result<()>>>>,
    _root: tempfile::TempDir,
}

impl TestBackend {
    /// Starts a dual-plane (membership + carrier) test backend on `localhost:<port>`.
    pub async fn start() -> Self {
        Self::spawn(Some(unlimited_membership_policy()), Some(unlimited_carrier_policy()), None, None)
            .await
            .expect("starting dual-plane TestBackend")
    }

    /// Starts a carrier-only test backend (`membership = None`, `carrier = Some(...)`).
    pub async fn start_carrier_only() -> Self {
        Self::spawn(None, Some(unlimited_carrier_policy()), None, None)
            .await
            .expect("starting carrier-only TestBackend")
    }

    /// Starts a membership-only test backend advertising an optional external carrier URL.
    pub async fn start_membership_only(advertise_carrier: Option<String>) -> Self {
        Self::spawn(Some(unlimited_membership_policy()), None, advertise_carrier, None)
            .await
            .expect("starting membership-only TestBackend")
    }

    async fn spawn(
        membership: Option<Policy>,
        carrier: Option<CarrierPolicy>,
        advertise_carrier: Option<String>,
        port: Option<u16>,
    ) -> Result<Self> {
        ensure!(membership.is_some() || carrier.is_some(), "at least one role must be enabled");
        let root = tempfile::Builder::new().prefix("lmk-test-backend-").tempdir()?;
        let (ca_pem, key_pem) = shared_localhost_cert().clone();
        let (ca_path, key_path) = (root.path().join("cert.pem"), root.path().join("key.pem"));
        std::fs::write(&ca_path, &ca_pem)?;
        std::fs::write(&key_path, &key_pem)?;

        let state_dir = root.path().join("state");
        let port = port.unwrap_or_else(free_port);
        let mut config = ServeConfig::new("localhost", &state_dir);
        config.https_port = port;
        config.http_port = None;
        config.certificate = Certificate::Files { chain: ca_path, key: key_path };
        config.membership = membership;
        config.carrier = carrier;
        config.advertise_carrier = advertise_carrier;
        #[cfg(debug_assertions)]
        {
            config.fast_sqlite_for_test = true;
        }

        let domain = config.domain();
        let base_url = config.base_url();
        let advertised_carriers = config.advertised_carriers()?;
        let (service, directory) = if config.membership.is_some() {
            let svc = config.initialize()?;
            let Service::Serve { ref key, .. } = svc else { unreachable!() };
            let key_bytes: [u8; 32] = key.0.as_slice().try_into().expect("32-byte key");
            (Some(svc), Some(Directory { key: key_bytes, carriers: advertised_carriers }))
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
            if tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.is_ok() {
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
        Ok(Self { domain, base_url, port, ca_pem, service, directory, task: Mutex::new(Some(task)), _root: root })
    }

    /// The Plane 1 membership [`Service`] descriptor (panics if membership is disabled).
    pub fn service(&self) -> Service {
        self.service.clone().expect("membership role is disabled on this TestBackend")
    }

    /// The [`Directory`] published at `/.well-known/letmeknow.json`, or `None` for carrier-only.
    pub fn directory(&self) -> Option<Directory> {
        self.directory.clone()
    }

    /// Canonical service domain (`localhost:<port>`).
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// Canonical Plane 2 carrier base URL (`https://<domain>`).
    pub fn carrier_url(&self) -> &str {
        &self.base_url
    }

    /// Bound HTTPS port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// PEM-encoded self-signed CA certificate trusted for this backend.
    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    /// Stops the background server task and awaits socket closure. Safe to call multiple times.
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

    #[test]
    fn a_chosen_port_is_reserved_in_other_processes() {
        if let Ok(port) = std::env::var("LMK_TEST_RESERVED_PORT") {
            assert!(matches!(reservation(&port).try_lock(), Err(std::fs::TryLockError::WouldBlock)));
            assert_ne!(free_port().to_string(), port);
            return;
        }
        let port = free_port();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::a_chosen_port_is_reserved_in_other_processes", "--nocapture"])
            .env("LMK_TEST_RESERVED_PORT", port.to_string())
            .output()
            .unwrap();
        assert!(child.status.success(), "{}{}", String::from_utf8_lossy(&child.stdout), String::from_utf8_lossy(&child.stderr));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn backend_roles_trust_bundle_and_restart_directory_preservation() {
        let mut dual = TestBackend::start().await;
        let carrier = TestBackend::start_carrier_only().await;
        let hub = TestBackend::start_membership_only(Some(carrier.carrier_url().to_owned())).await;
        assert!(carrier.directory().is_none());
        assert_eq!(hub.directory().unwrap().carriers, vec![carrier.carrier_url().to_owned()]);

        let http = build_http_client(tls_config_trusting(&[&dual, &carrier, &hub]), EgressPolicy::AllowLoopback, None).unwrap();
        for b in [&dual, &carrier, &hub] {
            assert_eq!(http.get(format!("{}/ping", b.carrier_url())).send().await.unwrap().status(), 200);
        }

        // Reassigning drops the shut-down `dual` AFTER the restarted backend has published on `domain`.
        let (port, domain, orig_dir) = (dual.port(), dual.domain().to_owned(), dual.directory().unwrap());
        assert_eq!(resolve()(domain.clone()).await.unwrap().dir, orig_dir);
        dual.shutdown().await;
        assert!(resolve()(domain.clone()).await.is_err());

        dual = TestBackend::spawn(Some(unlimited_membership_policy()), Some(unlimited_carrier_policy()), None, Some(port)).await.unwrap();
        let restarted = dual.directory().unwrap();
        assert_ne!(restarted.key, orig_dir.key);
        assert_eq!(resolve()(domain.clone()).await.unwrap().dir, restarted);
        dual.shutdown().await;
        assert!(resolve()(domain).await.is_err());
    }
}
