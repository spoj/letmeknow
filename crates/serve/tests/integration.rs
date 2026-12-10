use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, OnceLock, atomic::{AtomicBool, AtomicUsize, Ordering}},
    time::Duration,
};

use ed25519_dalek::{Signature, VerifyingKey};
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::{TokioExecutor, TokioIo};
use lmk_membership::{client::ServeClient, store::Store};
use lmk_proto::{
    Bytes as ProtoBytes,
    directory::Directory,
    group::Service,
    head,
    membership::{Answer, Append, Appended, Heads, Known, Moved, Page, Read, Refusal, refusal_message},
    sf::{
        CarrierKeys, HEADER_FULL, HEADER_PK, HEADER_SIG, HEADER_STORE_EPOCH, HEADER_TAG,
        PullRequest, PutResponse, SF_BUCKETS, SF_KIND_HELD_INLINE, WatchRequest, WatchResponse,
        WatchTag, decode_pull_response, open_v1, seal_v1, sign_put,
    },
};
use lmk_serve::{
    CarrierPolicy, Certificate, ServeConfig,
    carrier::{
        FullScope, MailboxStore, POWER_LOSS_SEQ_BUMP, PutError, SF_RAM_DISK_DEFAULT, StoreConfig,
        store::{
            PullEncoded, SQL_DEDUP, SQL_IDLE_TAGS, SQL_PULL_ITEMS, SQL_SOURCE_BYTES,
            SQL_SOURCE_TTL_EXPIRE, SQL_TAG_HEAD, SQL_TAG_TTL_EXPIRE, SQL_TTL_EXPIRE,
        },
    },
    serve, serve_with_shutdown,
};
use rusqlite::{Connection, StatementStatus::{FullscanStep, Sort, VmStep}, params, params_from_iter, types::Value};
use rustls::pki_types::{CertificateDer, ServerName};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpStream, time::timeout};

const APPEND: &str = "/membership/6/append";

fn free_port() -> u16 {
    static TAKEN: std::sync::Mutex<Vec<std::fs::File>> = std::sync::Mutex::new(Vec::new());
    let dir = std::env::temp_dir().join("lmk-test-ports");
    std::fs::create_dir_all(&dir).unwrap();
    loop {
        let port = 1024 + (u16::from_le_bytes(lmk_proto::random::random::<2>()) % (32768 - 1024));
        let file = std::fs::File::options().read(true).write(true).create(true).truncate(false).open(dir.join(port.to_string())).unwrap();
        if file.try_lock().is_err() { continue; }
        let sock = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None).unwrap();
        let _ = sock.set_only_v6(false);
        if sock.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)).into()).is_ok() {
            TAKEN.lock().unwrap().push(file);
            return port;
        }
    }
}

fn shared_localhost_cert() -> &'static (String, String, CertificateDer<'static>) {
    static CERT: OnceLock<(String, String, CertificateDer<'static>)> = OnceLock::new();
    CERT.get_or_init(|| {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        (ck.cert.pem(), ck.signing_key.serialize_pem(), ck.cert.der().clone())
    })
}

fn write_cert_files(dir: &Path) -> (Certificate, CertificateDer<'static>) {
    std::fs::create_dir_all(dir).unwrap();
    let (cert_pem, key_pem, cert_der) = shared_localhost_cert();
    let (chain, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&chain, cert_pem).unwrap();
    std::fs::write(&key, key_pem).unwrap();
    (Certificate::Files { chain, key }, cert_der.clone())
}

fn init_store(state: &Path, fast: bool) {
    #[cfg(debug_assertions)]
    if fast { Store::initialize_fast_for_test(state).unwrap(); return; }
    let _ = fast;
    Store::initialize(state).unwrap();
}

fn open_store_fast(state: &Path) -> Store {
    #[cfg(debug_assertions)]
    { Store::open_fast_for_test(state).unwrap() }
    #[cfg(not(debug_assertions))]
    { Store::open(state).unwrap() }
}

fn client_tls_config(cert: &CertificateDer<'static>, alpn: &[&[u8]]) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions().unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    cfg
}

async fn tls_over(tcp: TcpStream, cert: &CertificateDer<'static>, alpn: &[&[u8]]) -> tokio_rustls::client::TlsStream<TcpStream> {
    tokio_rustls::TlsConnector::from(Arc::new(client_tls_config(cert, alpn)))
        .connect(ServerName::try_from("localhost").unwrap(), tcp).await.unwrap()
}

struct TestServer {
    _dir: tempfile::TempDir,
    state: PathBuf,
    https: u16,
    http: Option<u16>,
    cert: CertificateDer<'static>,
    base: String,
    service: Option<Service>,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl TestServer {
    async fn start(with_http: bool, customize: impl FnOnce(&mut ServeConfig, &Path)) -> Self {
        Self::start_with(with_http, true, customize).await
    }

    async fn start_with(with_http: bool, init_membership: bool, customize: impl FnOnce(&mut ServeConfig, &Path)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        if init_membership { init_store(&state, true); }
        let (cert_cfg, cert) = write_cert_files(if init_membership { &state } else { dir.path() });
        let mut config = ServeConfig::new("localhost", &state);
        config.https_port = free_port();
        config.http_port = with_http.then(free_port);
        config.certificate = cert_cfg;
        if !init_membership { config.membership = None; }
        config.carrier = Some(CarrierPolicy::ram_only_default());
        #[cfg(debug_assertions)]
        { config.fast_sqlite_for_test = true; }
        customize(&mut config, &state);
        let (https, http) = (config.https_port, config.http_port);
        let service = config.membership.is_some().then(|| config.service().unwrap());
        let task = tokio::spawn(serve(config));
        wait_for_https(https).await;
        Self { _dir: dir, state, https, http, cert, base: format!("https://localhost:{https}"), service, task }
    }

    fn client(&self) -> reqwest::Client {
        self.client_ip(None)
    }

    fn client_ip(&self, ip: Option<IpAddr>) -> reqwest::Client {
        let mut b = reqwest::Client::builder()
            .tls_backend_preconfigured(client_tls_config(&self.cert, &[b"h2", b"http/1.1"]))
            .no_proxy();
        if let Some(ip) = ip { b = b.resolve("localhost", SocketAddr::new(ip, self.https)); }
        b.build().unwrap()
    }

    async fn tls_h1(&self, host: &str) -> tokio_rustls::client::TlsStream<TcpStream> {
        tls_over(TcpStream::connect((host, self.https)).await.unwrap(), &self.cert, &[b"http/1.1"]).await
    }

    async fn raw(&self, host: &str, req: &[u8]) -> String {
        let mut tls = self.tls_h1(host).await;
        tls.write_all(req).await.unwrap();
        let mut resp = Vec::new();
        let _ = tls.read_to_end(&mut resp).await;
        String::from_utf8(resp).unwrap()
    }

    async fn get(&self, path: &str) -> String {
        self.raw("127.0.0.1", format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()).await
    }

    async fn h2(&self, stream_w: Option<u32>, conn_w: Option<u32>) -> (hyper::client::conn::http2::SendRequest<Full<Bytes>>, tokio::task::JoinHandle<hyper::Result<()>>) {
        let tls = tls_over(TcpStream::connect((Ipv4Addr::LOCALHOST, self.https)).await.unwrap(), &self.cert, &[b"h2"]).await;
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        let mut b = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        if let Some(w) = stream_w { b.adaptive_window(false).initial_stream_window_size(w); }
        if let Some(w) = conn_w { b.initial_connection_window_size(w); }
        let (sender, conn) = b.handshake::<_, Full<Bytes>>(TokioIo::new(tls)).await.unwrap();
        (sender, tokio::spawn(conn))
    }

    async fn sf_put(&self, c: &reqwest::Client, keys: &CarrierKeys, sig: [u8; 64], wire: Vec<u8>) -> reqwest::Response {
        sf_put(c, &self.base, keys, sig, wire).await
    }

    async fn sf_pull(&self, c: &reqwest::Client, tag: &[u8; 32], after: u64, limit: u32) -> reqwest::Response {
        c.post(format!("{}/sf/1/pull", self.base))
            .body(serde_json::to_vec(&PullRequest { tag: hex::encode(tag), after, limit }).unwrap())
            .send().await.unwrap()
    }

    async fn sf_watch(&self, c: &reqwest::Client, tag: &[u8; 32], after: u64, timeout_ms: u64) -> reqwest::Response {
        c.post(format!("{}/sf/1/watch", self.base))
            .body(serde_json::to_vec(&WatchRequest { tags: vec![WatchTag { tag: hex::encode(tag), after }], timeout_ms }).unwrap())
            .send().await.unwrap()
    }
}

async fn wait_for_https(port: u16) {
    for _ in 0..100 {
        if TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.is_ok() { return; }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("HTTPS server on port {port} did not bind in time");
}

async fn http_get(port: u16, req: &str) -> String {
    let mut tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.unwrap();
    tcp.write_all(req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    tcp.read_to_string(&mut resp).await.unwrap();
    resp
}

fn small_recv_tcp(port: u16) -> TcpStream {
    let sock = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    sock.set_recv_buffer_size(4 << 10).unwrap();
    sock.connect(&SocketAddr::from((Ipv4Addr::LOCALHOST, port)).into()).unwrap();
    sock.set_nonblocking(true).unwrap();
    TcpStream::from_std(sock.into()).unwrap()
}

async fn assert_stalled_408(conns: Vec<tokio_rustls::client::TlsStream<TcpStream>>) {
    for mut tls in conns {
        let mut buf = Vec::new();
        let _ = timeout(Duration::from_secs(5), tls.read_to_end(&mut buf)).await.unwrap();
        assert!(String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 408"));
    }
}

fn assert_507(r: &reqwest::Response, scope: &str) {
    assert_eq!(
        (r.status().as_u16(), r.headers().get(HEADER_FULL).and_then(|v| v.to_str().ok()), r.headers().get("retry-after").and_then(|v| v.to_str().ok())),
        (507, Some(scope), Some("60")),
    );
}

async fn h2_send(sender: &mut hyper::client::conn::http2::SendRequest<Full<Bytes>>, method: Method, uri: &str, body: Vec<u8>) -> hyper::Response<hyper::body::Incoming> {
    sender.send_request(Request::builder().method(method).uri(uri).header("host", "localhost").body(Full::new(Bytes::from(body))).unwrap()).await.unwrap()
}

fn append_json(cap: u8, entry: &[u8]) -> Vec<u8> {
    serde_json::to_vec(&Append { capability: [cap; 32], entries: vec![ProtoBytes(entry.to_vec())] }).unwrap()
}

fn read_json(cap: u8) -> Vec<u8> {
    serde_json::to_vec(&Read { capability: [cap; 32], after: 0 }).unwrap()
}

fn post_raw(path: &str, origin: Option<&str>, body: &[u8]) -> Vec<u8> {
    let origin = origin.map(|o| format!("Origin: {o}\r\n")).unwrap_or_default();
    let head = format!("POST {path} HTTP/1.1\r\nHost: localhost\r\n{origin}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    [head.as_bytes(), body].concat()
}

fn answer<T: DeserializeOwned>(resp: &str) -> Answer<T> {
    serde_json::from_str(resp.split_once("\r\n\r\n").unwrap().1).unwrap()
}

async fn resp_json<T: DeserializeOwned>(r: reqwest::Response) -> T {
    serde_json::from_slice(&r.bytes().await.unwrap()).unwrap()
}

async fn read_h1_response(tls: &mut tokio_rustls::client::TlsStream<TcpStream>) -> String {
    let mut bytes = Vec::new();
    loop {
        let mut chunk = [0; 4096];
        let n = tls.read(&mut chunk).await.unwrap();
        assert!(n > 0, "the connection closed");
        bytes.extend_from_slice(&chunk[..n]);
        let text = String::from_utf8_lossy(&bytes).to_string();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let length = head.lines().find_map(|l| l.to_lowercase().strip_prefix("content-length: ").map(|n| n.parse::<usize>().unwrap())).unwrap();
            if body.len() >= length { return text; }
        }
    }
}

async fn sf_put(client: &reqwest::Client, base: &str, keys: &CarrierKeys, sig: [u8; 64], wire: Vec<u8>) -> reqwest::Response {
    client.post(format!("{base}/sf/1/put"))
        .header(HEADER_TAG, hex::encode(keys.tag))
        .header(HEADER_PK, hex::encode(keys.write_pk))
        .header(HEADER_SIG, hex::encode(sig))
        .body(wire)
        .send().await.unwrap()
}

fn signed_bucket(seed: u8, bucket_idx: usize) -> (CarrierKeys, Vec<u8>, [u8; 64]) {
    let keys = CarrierKeys::from_ikm(&[seed; 32]);
    let wire = vec![seed; SF_BUCKETS[bucket_idx]];
    let sig = sign_put(&keys.write_sk, &keys.tag, &wire);
    (keys, wire, sig)
}

fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

struct ClockResetGuard;
impl Drop for ClockResetGuard {
    fn drop(&mut self) {
        lmk_proto::clock::set(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64);
    }
}

// ============================================================================
// Offline initialization, restart fail-closed, and advertised carrier rules
// ============================================================================

#[tokio::test]
async fn offline_initialization_restart_and_advertised_carriers() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state");
    let config = ServeConfig::new("relay.example", &path);
    assert!(config.service().is_err() && !path.exists());
    let public = config.initialize().unwrap();
    assert_eq!(config.service().unwrap(), public);
    let Service::Serve { key, domain, .. } = public else { panic!("expected serve") };
    assert_eq!(domain, "relay.example");
    let store = Store::open(&path).unwrap();
    assert_eq!(key.0, store.key().verifying_key().as_bytes());
    assert!(config.initialize().is_err());
    assert_eq!(std::fs::read(path.join("membership.key")).unwrap(), store.key().to_bytes());
    drop(store);

    let bad_path = dir.path().join("bad-domain");
    assert!(ServeConfig::new("https://relay.example", &bad_path).initialize().is_err() && !bad_path.exists());
    ServeConfig::new("relay.example", &bad_path).initialize().unwrap();

    let no_mem_path = dir.path().join("no-mem");
    let mut no_mem = ServeConfig::new("relay.example", &no_mem_path);
    no_mem.membership = None;
    assert!(no_mem.initialize().is_err() && no_mem.service().is_err() && !no_mem_path.exists());

    // Restart rejects missing membership.db BEFORE certificates, carrier.db, or ACME.
    let missing_path = dir.path().join("missing-db");
    let mut restart = ServeConfig::new("localhost", &missing_path);
    restart.initialize().unwrap();
    std::fs::remove_file(missing_path.join("membership.db")).unwrap();
    restart.certificate = Certificate::Files { chain: missing_path.join("no-cert"), key: missing_path.join("no-key") };
    assert!(serve(restart).await.unwrap_err().to_string().contains("unable to open database"));
    assert!(!missing_path.join("membership.db").exists() && !missing_path.join("carrier.db").exists() && !missing_path.join("acme").exists());

    let mut cfg = ServeConfig::new("relay.example", &path);
    assert_eq!(cfg.advertised_carriers().unwrap(), vec!["https://relay.example".to_owned()]);
    cfg.carrier = None;
    assert!(cfg.advertised_carriers().unwrap().is_empty());
    cfg.advertise_carrier = Some("https://box.example".to_owned());
    assert_eq!(cfg.advertised_carriers().unwrap(), vec!["https://box.example".to_owned()]);
    cfg.advertise_carrier = Some("https://box.example/sf/1".to_owned());
    assert!(cfg.advertised_carriers().is_err());
}

// ============================================================================
// Routing, CSRF/method guards, ServeClient round-trip, PQ TLS & journal privacy
// ============================================================================

#[tokio::test(flavor = "multi_thread")]
async fn serves_membership_and_carrier_routing_and_csrf_guards() {
    let srv = TestServer::start(true, |_, _| {}).await;
    let (https, http) = (srv.https, srv.http.unwrap());
    let service = srv.service.clone().unwrap();

    for path in ["/", "/i", "/index.html", "/app.js", "/sw.js", "/membership", "/relay", "/missing.js"] {
        assert!(srv.get(path).await.starts_with("HTTP/1.1 404"), "{path}");
    }
    assert!(srv.get("/ping").await.starts_with("HTTP/1.1 200"));

    let Service::Serve { key, .. } = &service else { unreachable!() };
    let health = srv.get("/health").await;
    assert!(health.starts_with("HTTP/1.1 200"));
    let hjson: serde_json::Value = serde_json::from_str(health.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!((&hjson["version"], &hjson["membership"]), (&serde_json::json!(env!("CARGO_PKG_VERSION")), &serde_json::json!(hex::encode(&key.0))));
    assert_eq!((hjson["roles"]["membership"].as_bool(), hjson["roles"]["carrier"].as_bool()), (Some(true), Some(true)));

    let dir_resp = srv.get("/.well-known/letmeknow.json").await;
    assert!(dir_resp.starts_with("HTTP/1.1 200") && dir_resp.to_lowercase().contains("content-type: application/json"));
    let directory = Directory::parse(dir_resp.split_once("\r\n\r\n").unwrap().1.as_bytes()).unwrap();
    assert_eq!((directory.key.to_vec(), directory.carriers), (key.0.clone(), vec![srv.base.clone()]));

    let portal = http_get(http, "GET /generate_204 HTTP/1.1\r\nHost: localhost\r\nX-Iroh-Challenge: abc\r\nConnection: close\r\n\r\n").await;
    assert!(portal.starts_with("HTTP/1.1 301") && !portal.to_lowercase().contains("x-iroh-response") && portal.to_lowercase().contains(&format!("location: {}/generate_204", srv.base)));
    assert!(http_get(http, "GET /i?x HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.to_lowercase().contains(&format!("location: {}/i?x", srv.base)));

    // ServeClient round-trip via shared lmk_carrier::https_post_bounded.
    let client_http = srv.client();
    let post: lmk_membership::client::Post = Arc::new(move |_: String, route, body| {
        let http = client_http.clone();
        Box::pin(async move {
            let domain = format!("localhost:{https}");
            let (status, reply) = lmk_carrier::https_post_bounded(&http, &format!("https://{domain}{route}"), body, Duration::from_secs(10), lmk_proto::membership::MAX_BODY, || "too large".into()).await?;
            lmk_membership::client::answered(&domain, status, reply)
        })
    });
    let client = ServeClient::for_service(post, &service, false).unwrap();
    client.append(&[7; 32], &[b"commit".to_vec()]).await.unwrap();
    let key_arr: [u8; 32] = key.0.as_slice().try_into().unwrap();
    let page = client.read(&[7; 32], &lmk_membership::Frontier::empty(key_arr, head::reference(&key_arr, &[7; 32]))).await.unwrap();
    assert_eq!(page.entries[0].0, b"commit");
    let head = client.heads(&[[7; 32]]).await.unwrap()[0].as_ref().unwrap().clone();
    assert_eq!((head.length, head.hash), (page.head.length, page.head.hash));

    // CSRF Origin refusal (403), method refusal (405), unknown version (404), signed Policy refusal.
    let vk = VerifyingKey::from_bytes(&key_arr).unwrap();
    let ok = srv.raw("127.0.0.1", &post_raw(APPEND, None, &append_json(7, b"one"))).await;
    assert!(ok.starts_with("HTTP/1.1 200") && !ok.to_lowercase().contains("access-control-allow-origin"));
    let Answer::Ok(appended) = answer::<Appended>(&ok) else { panic!("{ok}") };
    assert!(appended.head.verify(&vk));

    assert!(srv.raw("127.0.0.1", &post_raw(APPEND, Some("https://letmeknow.dev"), &append_json(8, b"x"))).await.starts_with("HTTP/1.1 403"));
    let Answer::Ok(p8) = answer::<Page>(&srv.raw("127.0.0.1", &post_raw("/membership/6/read", None, &read_json(8))).await) else { panic!() };
    assert!(p8.entries.is_empty());

    assert!(srv.raw("127.0.0.1", b"GET /membership/6/read HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.starts_with("HTTP/1.1 405"));
    assert!(srv.raw("127.0.0.1", &post_raw("/membership/2/append", None, &append_json(7, b"x"))).await.starts_with("HTTP/1.1 404"));
    for path in ["/ping", "/health", "/.well-known/letmeknow.json"] {
        assert!(srv.raw("127.0.0.1", format!("HEAD {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()).await.starts_with("HTTP/1.1 200"));
        let p = srv.raw("127.0.0.1", &post_raw(path, None, b"{}")).await;
        assert!(p.starts_with("HTTP/1.1 405") && p.to_lowercase().contains("allow: get, head"));
    }
    for path in ["/ping", "/health"] {
        assert!(srv.raw("127.0.0.1", format!("CONNECT {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()).await.starts_with("HTTP/1.1 405"));
    }
    let bad = srv.raw("127.0.0.1", &post_raw(APPEND, None, b"not json")).await;
    let Answer::<()>::Refused { refusal, sig } = answer(&bad) else { panic!("{bad}") };
    assert!(matches!(refusal, Refusal::Policy));
    assert!(Signature::from_slice(&sig.0).is_ok_and(|s| vk.verify_strict(&refusal_message(Refusal::Policy, b"not json"), &s).is_ok()));
}

#[tokio::test(flavor = "multi_thread")]
async fn stalled_handshakes_idle_keepalive_stalled_drain_and_h2_zero_window() {
    let srv = TestServer::start(true, |cfg, state| {
        cfg.handshake_timeout = Duration::from_millis(250);
        cfg.headers_timeout = Duration::from_millis(700);
        cfg.drain_timeout = Duration::from_millis(200);
        cfg.small_drain_timeout = Duration::from_millis(250);
        cfg.h2_idle_timeout = Duration::from_millis(200);
        let store = open_store_fast(state);
        store.append(&store.log(&[3; 32]), &[ProtoBytes(vec![1; 1 << 20]), ProtoBytes(vec![2; 1 << 20])]).unwrap();
    }).await;

    for port in [srv.https, srv.http.unwrap()] {
        let mut silent = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.unwrap();
        assert!(timeout(Duration::from_secs(5), silent.read_to_end(&mut Vec::new())).await.is_ok(), "port {port} hung");
    }

    // Idle HTTP/1.1 survives past handshake_timeout (320ms > 250ms) and after membership drain (200ms).
    let mut tls = srv.tls_h1("127.0.0.1").await;
    let health = b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let ping = b"GET /ping HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let heads = String::from_utf8(post_raw("/membership/6/heads", None, &serde_json::to_vec(&Heads { logs: vec![] }).unwrap())).unwrap().replace("Connection: close\r\n", "");
    for (req, delay) in [(health.as_slice(), 320), (health.as_slice(), 0), (heads.as_bytes(), 200), (ping.as_slice(), 200), (ping.as_slice(), 120), (heads.as_bytes(), 0)] {
        tls.write_all(req).await.unwrap();
        assert!(read_h1_response(&mut tls).await.starts_with("HTTP/1.1 200"));
        if delay > 0 { tokio::time::sleep(Duration::from_millis(delay)).await; }
    }
    drop(tls);

    // Membership answer that does not drain closes after drain_timeout (200ms); 12 pipelined reads (~32 MiB)
    // exceed OS loopback buffers (incl. macOS XNU lo0 ~3-4 MiB) before reader starts draining.
    let read = post_raw("/membership/6/read", None, &read_json(3));
    let page_len = srv.raw("127.0.0.1", &read).await.len();
    let (mut reader, mut writer) = tokio::io::split(tls_over(small_recv_tcp(srv.https), &srv.cert, &[b"http/1.1"]).await);
    writer.write_all(String::from_utf8(read).unwrap().replace("Connection: close\r\n", "").repeat(12).as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1_800)).await;
    let mut received = Vec::new();
    let _ = timeout(Duration::from_secs(10), reader.read_to_end(&mut received)).await.expect("stalled conn kept open");
    assert!(received.len() < 12 * page_len);

    // H2 zero-window full-body (/health & 404) resets stream on small_drain_timeout and fires h2_idle_timeout.
    let srv_ref = &srv;
    let probe = |path: &'static str, expected: u16| async move {
        let (mut sender, conn_task) = srv_ref.h2(Some(0), None).await;
        let mut resp = h2_send(&mut sender, Method::GET, path, Vec::new()).await;
        assert_eq!(resp.status().as_u16(), expected, "{path}");
        assert!(timeout(Duration::from_secs(5), conn_task).await.is_ok(), "{path}: H2 pinned");
        assert!(timeout(Duration::from_secs(5), resp.body_mut().collect()).await.unwrap().is_err());
        drop(sender);
    };
    tokio::join!(probe("/health", 200), probe("/does-not-exist", 404));
}

#[tokio::test(flavor = "multi_thread")]
async fn connection_caps_port_80_stalled_301_chunked_put_and_h2_idle_timeout() {
    let srv = TestServer::start(true, |cfg, _| {
        cfg.max_connections = 3;
        cfg.max_connections_per_ip = 2;
        cfg.handshake_timeout = Duration::from_millis(300);
        cfg.h2_idle_timeout = Duration::from_millis(250);
    }).await;
    let http = srv.http.unwrap();

    // 1. Port-80 per-IP (2) and global (3) caps, ::1 isolation, and stalled 301 drain timeout.
    let (_h1, _h2) = (TcpStream::connect((Ipv4Addr::LOCALHOST, http)).await.unwrap(), TcpStream::connect((Ipv4Addr::LOCALHOST, http)).await.unwrap());
    tokio::time::sleep(Duration::from_millis(40)).await;
    let check_closed = |port: u16, path: &'static str| async move {
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.unwrap();
        let _ = s.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()).await;
        let mut buf = Vec::new();
        let _ = timeout(Duration::from_secs(2), s.read_to_end(&mut buf)).await.unwrap();
        assert!(buf.is_empty(), "{path} was not refused");
    };
    check_closed(http, "/cap").await;

    let mut v6 = TcpStream::connect((Ipv6Addr::LOCALHOST, http)).await.unwrap();
    v6.write_all(b"GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut v6_resp = String::new();
    v6.read_to_string(&mut v6_resp).await.unwrap();
    assert!(v6_resp.starts_with("HTTP/1.1 301"));

    let _h3 = TcpStream::connect((Ipv6Addr::LOCALHOST, http)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    check_closed(http, "/global").await;
    drop((_h1, _h2, _h3));
    tokio::time::sleep(Duration::from_millis(40)).await;

    let mut writer = small_recv_tcp(http);
    let req = format!("GET /{} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", "a".repeat(300 << 10));
    let received = timeout(Duration::from_secs(5), async {
        let _ = writer.write_all(req.as_bytes()).await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        let mut r = Vec::new();
        let _ = writer.read_to_end(&mut r).await;
        r
    }).await.expect("stalled port-80 301 hung");
    assert!(received.len() < req.len());
    assert!(http_get(http, "GET /after HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.starts_with("HTTP/1.1 301"));

    // 2. Chunked PUT without Content-Length returns 411; HTTPS per-IP cap (2) rejects 3rd pre-TLS while ::1 passes; idle H2 closes.
    let (keys, _, sig) = signed_bucket(0x77, 0);
    let chunked = format!("POST /sf/1/put HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n{HEADER_TAG}: {}\r\n{HEADER_PK}: {}\r\n{HEADER_SIG}: {}\r\nConnection: close\r\n\r\n0\r\n\r\n", hex::encode(keys.tag), hex::encode(keys.write_pk), hex::encode(sig));
    assert!(srv.raw("127.0.0.1", chunked.as_bytes()).await.starts_with("HTTP/1.1 411"));

    let h1_conn = tokio_rustls::TlsConnector::from(Arc::new(client_tls_config(&srv.cert, &[b"http/1.1"])));
    let held = (srv.tls_h1("127.0.0.1").await, srv.tls_h1("127.0.0.1").await);
    assert!(h1_conn.connect(ServerName::try_from("localhost").unwrap(), TcpStream::connect((Ipv4Addr::LOCALHOST, srv.https)).await.unwrap()).await.is_err());
    assert!(srv.raw("::1", b"GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.starts_with("HTTP/1.1 200"));
    drop(held);
    tokio::time::sleep(Duration::from_millis(40)).await;

    let (mut sender, conn_task) = srv.h2(None, None).await;
    let ping = h2_send(&mut sender, Method::GET, "/ping", Vec::new()).await;
    assert_eq!(ping.status(), 200);
    let _ = ping.into_body().collect().await.unwrap();
    assert!(timeout(Duration::from_secs(2), conn_task).await.is_ok(), "idle H2 connection not closed");
}

#[tokio::test(flavor = "multi_thread")]
async fn plane1_concurrency_stalled_bodies_and_append_floor() {
    // 1. Concurrent small reads + per-source requests_at_once isolation.
    {
        let srv = TestServer::start(false, |cfg, state| {
            open_store_fast(state).append(&open_store_fast(state).log(&[42; 32]), &[ProtoBytes(b"hello-xm1".to_vec())]).unwrap();
            cfg.body_timeout = Duration::from_millis(250);
            cfg.membership = Some(lmk_membership::service::Policy { db_work: 1, bytes_at_once: 2 << 20, bytes_at_once_in_all: 4 << 20, requests_at_once: 4, reads_per_minute: 20, ..Default::default() });
        }).await;
        let http = srv.client();
        let read_url = format!("{}/membership/6/read", srv.base);
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let (http, url) = (http.clone(), read_url.clone());
            tasks.push(tokio::spawn(async move {
                let r = http.post(&url).body(read_json(42)).send().await.unwrap();
                assert_eq!(r.status(), 200);
                assert!(matches!(resp_json::<Answer<Page>>(r).await, Answer::Ok(p) if p.entries.len() == 1));
            }));
        }
        for t in tasks { t.await.unwrap(); }

        let mut held = Vec::new();
        for _ in 0..4 {
            let mut tls = srv.tls_h1("127.0.0.1").await;
            tls.write_all(format!("POST {APPEND} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\n").as_bytes()).await.unwrap();
            held.push(tls);
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(srv.raw("127.0.0.1", &post_raw(APPEND, None, &append_json(1, b"x"))).await.starts_with("HTTP/1.1 503"));
        assert!(srv.raw("::1", &post_raw(APPEND, None, &append_json(2, b"x"))).await.starts_with("HTTP/1.1 200"));
        drop(held);
    }

    // 2. Stalled Plane 1 read bodies abort 408, debit reads quota (429), and don't starve ::1.
    {
        let srv = TestServer::start(false, |cfg, _| {
            cfg.body_timeout = Duration::from_millis(250);
            cfg.membership = Some(lmk_membership::service::Policy { bytes_at_once: 2 << 20, bytes_at_once_in_all: 4 << 20, requests_at_once: 8, reads_per_minute: 2, ..Default::default() });
        }).await;
        let mut stalled = Vec::new();
        for _ in 0..2 {
            let mut tls = srv.tls_h1("127.0.0.1").await;
            tls.write_all(b"POST /membership/6/read HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 1048576\r\nConnection: close\r\n\r\n").await.unwrap();
            stalled.push(tls);
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
        let h_resp = srv.raw("::1", &post_raw("/membership/6/heads", None, &serde_json::to_vec(&Heads { logs: vec![] }).unwrap())).await;
        assert!(h_resp.starts_with("HTTP/1.1 200") && matches!(answer::<Moved>(&h_resp), Answer::Ok(_)));
        assert_stalled_408(stalled).await;
        assert!(srv.raw("127.0.0.1", &post_raw("/membership/6/read", None, &read_json(5))).await.starts_with("HTTP/1.1 429"));
    }

    // 3. Small Route::Append keeps 4 KiB admission floor so committed Append never returns 503.
    {
        let srv = TestServer::start(false, |cfg, _| {
            cfg.membership = Some(lmk_membership::service::Policy { bytes_at_once: 4 << 10, bytes_at_once_in_all: 4 << 10, ..Default::default() });
        }).await;
        let resp = srv.raw("127.0.0.1", &post_raw(APPEND, None, &append_json(77, &[1]))).await;
        assert!(resp.starts_with("HTTP/1.1 200") && matches!(answer::<Appended>(&resp), Answer::Ok(_)));
    }
}

#[derive(Clone, Default)]
struct Journal(Arc<std::sync::Mutex<Vec<u8>>>);
impl std::io::Write for Journal {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}

fn secret_forms(bytes: &[u8]) -> Vec<String> {
    use base64::Engine;
    vec![hex::encode(bytes), base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes), format!("{bytes:?}")]
}

#[tokio::test(flavor = "multi_thread")]
async fn the_journal_holds_no_addresses_keys_or_capabilities() {
    let journal = Journal::default();
    let writer = journal.clone();
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::new("info,lmk_membership=trace,lmk_serve=trace")).with_ansi(false).with_writer(move || writer.clone()).init();
    tracing::info!("the control line");

    let srv = TestServer::start(false, |_, _| {}).await;
    let Service::Serve { key, .. } = srv.service.as_ref().unwrap() else { unreachable!() };
    let key: [u8; 32] = key.0.as_slice().try_into().unwrap();
    let capability = [7u8; 32];
    let heads = serde_json::to_vec(&Heads { logs: vec![Known(capability, 0)] }).unwrap();
    assert!(srv.raw("127.0.0.1", &post_raw(APPEND, None, &append_json(7, b"one"))).await.starts_with("HTTP/1.1 200"));
    assert!(srv.raw("127.0.0.1", &post_raw("/membership/6/read", None, &read_json(7))).await.starts_with("HTTP/1.1 200"));
    let Answer::<Moved>::Ok(m) = answer(&srv.raw("127.0.0.1", &post_raw("/membership/6/heads", None, &heads)).await) else { panic!() };
    assert_eq!(m.heads.len(), 1);

    let ck = CarrierKeys::from_ikm(&[0x5a; 32]);
    let wire = seal_v1(&ck.tag, &ck.outer_aead_key, &ck.nonce_key, SF_KIND_HELD_INLINE, b"super-secret-carrier-payload").unwrap();
    let wire_sha = sha256(&wire);
    let sig = sign_put(&ck.write_sk, &ck.tag, &wire);
    let mut bad_sig = sig;
    bad_sig[0] ^= 0xff;
    let http = srv.client();
    for (s, status) in [(sig, 200), (sig, 200), (bad_sig, 403)] {
        assert_eq!(srv.sf_put(&http, &ck, s, wire.clone()).await.status().as_u16(), status);
    }
    assert_eq!(srv.sf_pull(&http, &ck.tag, 0, 16).await.status(), 200);
    assert_eq!(srv.sf_watch(&http, &ck.tag, 0, 50).await.status(), 200);

    let mut failed = TcpStream::connect((Ipv4Addr::LOCALHOST, srv.https)).await.unwrap();
    failed.write_all(b"not a TLS handshake\r\n\r\n").await.unwrap();
    let _ = failed.read_to_end(&mut Vec::new()).await;

    let store = open_store_fast(&srv.state);
    while store.expire(i64::MAX as u64).unwrap() {}
    drop(store);
    assert!(matches!(answer::<Page>(&srv.raw("127.0.0.1", &post_raw("/membership/6/read", None, &read_json(7))).await), Answer::Expired { .. }));
    assert!(matches!(answer::<Moved>(&srv.raw("127.0.0.1", &post_raw("/membership/6/heads", None, &heads)).await), Answer::Ok(mv) if mv.expired.len() == 1));
    drop(srv);

    let text = String::from_utf8_lossy(&journal.0.lock().unwrap()).into_owned();
    assert!(text.contains("the control line"));
    for (what, forms) in [
        ("capability", secret_forms(&capability)), ("reference", secret_forms(&head::reference(&key, &capability))),
        ("key", secret_forms(&key)), ("carrier tag", secret_forms(&ck.tag)), ("carrier write_pk", secret_forms(&ck.write_pk)),
        ("carrier sig", secret_forms(&sig)), ("carrier bad_sig", secret_forms(&bad_sig)),
        ("carrier sha256", secret_forms(&wire_sha)), ("carrier ciphertext", secret_forms(&wire[..32])),
        ("address", vec!["127.0.0.1".into()]),
    ] {
        for form in forms { assert!(!text.contains(&form), "journal leaked {what} as {form}"); }
    }
}

/// Real durable SQLite test: graceful shutdown drains active H2 connections and truncates both WALs.
#[tokio::test(flavor = "multi_thread")]
async fn serve_with_shutdown_drains_connections_and_checkpoints_wals() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    init_store(&state, false);
    let (cert_cfg, cert) = write_cert_files(&state);
    let mut config = ServeConfig::new("localhost", &state);
    config.https_port = free_port();
    config.http_port = None;
    config.certificate = cert_cfg;
    config.carrier = Some(CarrierPolicy::default());
    let https = config.https_port;

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve_with_shutdown(config, async move { let _ = rx.await; }));
    wait_for_https(https).await;

    let http = reqwest::Client::builder().tls_backend_preconfigured(client_tls_config(&cert, &[b"h2", b"http/1.1"])).no_proxy().build().unwrap();
    let base = format!("https://localhost:{https}");
    assert_eq!(http.post(format!("{base}{APPEND}")).body(append_json(9, b"checkpoint-entry")).send().await.unwrap().status(), 200);
    let (keys, wire, sig) = signed_bucket(0x99, 0);
    assert_eq!(sf_put(&http, &base, &keys, sig, wire).await.status(), 200);

    tx.send(()).unwrap();
    timeout(Duration::from_secs(8), server).await.expect("shutdown hung").unwrap().unwrap();
    drop(http);

    for wal in ["membership.db-wal", "carrier.db-wal"] {
        let p = state.join(wal);
        if p.exists() { assert_eq!(std::fs::metadata(&p).unwrap().len(), 0, "{wal} not truncated"); }
    }
    let m_store = Store::open(&state).unwrap();
    assert_eq!(m_store.read(&m_store.log(&[9; 32]), 0).unwrap().entries[0].0, b"checkpoint-entry");
    let c_store = MailboxStore::open(Some(state), StoreConfig::default()).unwrap();
    assert_eq!(c_store.pull(&keys.tag, 0, 10).unwrap().items.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_prefers_x25519mlkem768_and_falls_back_to_x25519() {
    let srv = TestServer::start(false, |_, _| {}).await;
    let cert_pem = shared_localhost_cert().0.as_bytes();

    // 1. Production client <-> production server negotiates TLS 1.3 + h2 + X25519MLKEM768.
    let prod_tls = lmk_carrier::build_tls_config(Some(cert_pem)).unwrap();
    let pq = tokio_rustls::TlsConnector::from(Arc::new(prod_tls))
        .connect(ServerName::try_from("localhost").unwrap(), TcpStream::connect((Ipv4Addr::LOCALHOST, srv.https)).await.unwrap())
        .await.unwrap();
    assert_eq!((pq.get_ref().1.protocol_version(), pq.get_ref().1.alpn_protocol(), pq.get_ref().1.negotiated_key_exchange_group().map(|g| g.name())),
        (Some(rustls::ProtocolVersion::TLSv1_3), Some(b"h2".as_slice()), Some(rustls::NamedGroup::X25519MLKEM768)));
    drop(pq);

    // 2. Classical X25519-only ring client <-> production server falls back to X25519.
    let mut ring_x25519 = rustls::crypto::ring::default_provider();
    ring_x25519.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
    let mut roots = rustls::RootCertStore::empty();
    roots.add(srv.cert.clone()).unwrap();
    let mut classical_client = rustls::ClientConfig::builder_with_provider(Arc::new(ring_x25519.clone()))
        .with_safe_default_protocol_versions().unwrap().with_root_certificates(roots).with_no_client_auth();
    classical_client.alpn_protocols = vec![b"http/1.1".to_vec()];
    let mut cs = tokio_rustls::TlsConnector::from(Arc::new(classical_client))
        .connect(ServerName::try_from("localhost").unwrap(), TcpStream::connect((Ipv4Addr::LOCALHOST, srv.https)).await.unwrap())
        .await.unwrap();
    assert_eq!(cs.get_ref().1.negotiated_key_exchange_group().map(|g| g.name()), Some(rustls::NamedGroup::X25519));
    cs.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut body = String::new();
    cs.read_to_string(&mut body).await.unwrap();
    assert!(body.starts_with("HTTP/1.1 200"));
    drop(srv);

    // 3. Production client <-> classical X25519-only ring server falls back to X25519.
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut srv_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(ring_x25519))
        .with_safe_default_protocol_versions().unwrap().with_no_client_auth()
        .with_single_cert(vec![ck.cert.der().clone()], rustls::pki_types::PrivateKeyDer::Pkcs8(ck.signing_key.serialize_der().into())).unwrap();
    srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let peer = tokio::spawn(async move {
        let mut tls = acceptor.accept(listener.accept().await.unwrap().0).await.unwrap();
        let mut req = [0u8; 4];
        tls.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"ping");
        tls.write_all(b"pong").await.unwrap();
        tls.shutdown().await.unwrap();
    });
    let prod_to_classical = lmk_carrier::build_tls_config(Some(ck.cert.pem().as_bytes())).unwrap();
    let mut s = tokio_rustls::TlsConnector::from(Arc::new(prod_to_classical))
        .connect(ServerName::try_from("localhost").unwrap(), TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.unwrap()).await.unwrap();
    assert_eq!(s.get_ref().1.negotiated_key_exchange_group().map(|g| g.name()), Some(rustls::NamedGroup::X25519));
    s.write_all(b"ping").await.unwrap();
    let mut pong = [0u8; 4];
    s.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"pong");
    peer.await.unwrap();
}

// ============================================================================
// Plane 2 carrier round-trip, modes, SQLite query plans & store invariants
// ============================================================================

#[tokio::test(flavor = "multi_thread")]
async fn carrier_put_pull_watch_round_trip_and_modes() {
    // 1. Dual-plane round-trip: validation, dedup, paged pull, live watch wake & timeout.
    {
        let srv = TestServer::start(false, |_, _| {}).await;
        let client = srv.client();
        let keys = CarrierKeys::from_ikm(&[0x33; 32]);
        let (tag_hex, pk_hex) = (hex::encode(keys.tag), hex::encode(keys.write_pk));
        let wire0 = seal_v1(&keys.tag, &keys.outer_aead_key, &keys.nonce_key, SF_KIND_HELD_INLINE, b"msg-0").unwrap();
        let sig0 = sign_put(&keys.write_sk, &keys.tag, &wire0);

        let g = client.get(format!("{}/sf/1/put", srv.base)).send().await.unwrap();
        assert_eq!((g.status().as_u16(), g.headers().get("allow").unwrap().to_str().unwrap()), (405, "POST"));
        for (origin, tag_h, want) in [(Some("https://evil.example"), tag_hex.clone(), 403), (None, hex::encode([0xffu8; 32]), 403), (None, tag_hex.to_uppercase(), 400)] {
            let mut r = client.post(format!("{}/sf/1/put", srv.base)).header(HEADER_TAG, tag_h).header(HEADER_PK, &pk_hex).header(HEADER_SIG, hex::encode(sig0)).body(wire0.clone());
            if let Some(o) = origin { r = r.header("origin", o); }
            assert_eq!(r.send().await.unwrap().status().as_u16(), want);
        }
        let non_bucket = vec![0u8; 1234];
        assert_eq!(srv.sf_put(&client, &keys, sign_put(&keys.write_sk, &keys.tag, &non_bucket), non_bucket).await.status(), 400);
        let mut forged = sig0;
        forged[0] ^= 1;
        assert_eq!(srv.sf_put(&client, &keys, forged, wire0.clone()).await.status(), 403);

        let put0 = srv.sf_put(&client, &keys, sig0, wire0.clone()).await;
        assert_eq!((put0.status().as_u16(), put0.version(), put0.headers().get("cache-control").unwrap().to_str().unwrap()), (200, reqwest::Version::HTTP_2, "no-store"));
        let store_epoch = put0.headers().get(HEADER_STORE_EPOCH).unwrap().to_str().unwrap().to_owned();
        assert_eq!(store_epoch.len(), 16);
        let put0_json: PutResponse = resp_json(put0).await;
        assert!(put0_json.seq >= 1 && put0_json.sha256 == hex::encode(sha256(&wire0)));
        assert_eq!(resp_json::<PutResponse>(srv.sf_put(&client, &keys, sig0, wire0).await).await, put0_json);

        for i in 1..5u8 {
            let w = seal_v1(&keys.tag, &keys.outer_aead_key, &keys.nonce_key, SF_KIND_HELD_INLINE, format!("msg-{i}").as_bytes()).unwrap();
            assert_eq!(srv.sf_put(&client, &keys, sign_put(&keys.write_sk, &keys.tag, &w), w).await.status(), 200);
        }

        let (mut after, mut collected, mut pages) = (0u64, Vec::new(), 0);
        loop {
            let r = srv.sf_pull(&client, &keys.tag, after, 2).await;
            assert_eq!(r.headers().get(HEADER_STORE_EPOCH).unwrap(), store_epoch.as_str());
            let (next_seq, has_more, items) = decode_pull_response(&r.bytes().await.unwrap()).unwrap();
            pages += 1;
            for (_, w) in items {
                let (kind, inner) = open_v1(&keys.tag, &keys.outer_aead_key, &w).unwrap();
                assert_eq!(kind, SF_KIND_HELD_INLINE);
                collected.push(String::from_utf8(inner).unwrap());
            }
            after = next_seq;
            if !has_more { break; }
        }
        assert_eq!((pages, collected), (3, vec!["msg-0", "msg-1", "msg-2", "msg-3", "msg-4"].into_iter().map(String::from).collect()));
        let (ns, hm, its) = decode_pull_response(&srv.sf_pull(&client, &keys.tag, after, 10).await.bytes().await.unwrap()).unwrap();
        assert_eq!((ns, hm, its.len()), (after, false, 0));

        // Watch: immediate ready, live wake, and timeout.
        let imm: WatchResponse = resp_json(srv.sf_watch(&client, &keys.tag, 0, 5_000).await).await;
        assert_eq!((imm.ready.len(), imm.ready[0].head), (1, after));

        let watch_task = tokio::spawn({
            let (c, base, tag_hex) = (client.clone(), srv.base.clone(), tag_hex);
            async move {
                resp_json::<WatchResponse>(c.post(format!("{base}/sf/1/watch")).body(serde_json::to_vec(&WatchRequest { tags: vec![WatchTag { tag: tag_hex, after }], timeout_ms: 5_000 }).unwrap()).send().await.unwrap()).await
            }
        });
        tokio::time::sleep(Duration::from_millis(40)).await;
        let w5 = seal_v1(&keys.tag, &keys.outer_aead_key, &keys.nonce_key, SF_KIND_HELD_INLINE, b"msg-live").unwrap();
        let put5: PutResponse = resp_json(srv.sf_put(&client, &keys, sign_put(&keys.write_sk, &keys.tag, &w5), w5).await).await;
        let woken = timeout(Duration::from_secs(3), watch_task).await.unwrap().unwrap();
        assert_eq!((woken.ready.len(), woken.ready[0].head), (1, put5.seq));
        assert!(resp_json::<WatchResponse>(srv.sf_watch(&client, &keys.tag, put5.seq, 50).await).await.ready.is_empty());
    }

    // 2. Carrier-only + ram_only mode: no membership.db / carrier.db created, /health reports null membership.
    {
        let srv = TestServer::start_with(false, false, |cfg, _| {
            cfg.carrier = Some(CarrierPolicy { ram_only: true, disk: 32 << 20, ..CarrierPolicy::default() });
        }).await;
        let client = srv.client();
        assert_eq!(client.get(format!("{}/.well-known/letmeknow.json", srv.base)).send().await.unwrap().status(), 404);
        assert_eq!(client.post(format!("{}/membership/6/heads", srv.base)).body(r#"{"logs":[]}"#).send().await.unwrap().status(), 404);
        let h: serde_json::Value = resp_json(client.get(format!("{}/health", srv.base)).send().await.unwrap()).await;
        assert!(h["membership"].is_null() && h["roles"]["membership"] == false && h["roles"]["carrier"] == true);
        let (keys, wire, sig) = signed_bucket(0xa7, 0);
        assert_eq!(srv.sf_put(&client, &keys, sig, wire).await.status(), 200);
        assert!(!srv.state.join("carrier.db").exists() && !srv.state.join("membership.db").exists());
    }
}

#[test]
fn carrier_sqlite_query_plans_have_zero_fullscan_and_zero_sort_at_50k_rows() {
    assert_eq!(rusqlite::version(), "3.50.2");
    let dir = tempfile::tempdir().unwrap();
    let store = MailboxStore::open(Some(dir.path().to_path_buf()), StoreConfig::default()).unwrap();
    let db_path = store.db_path().unwrap().to_path_buf();
    drop(store);

    let conn = Connection::open(&db_path).unwrap();
    let population = 50_000i64;
    conn.execute_batch(&format!(
        "BEGIN;
         WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<{population})
         INSERT INTO tag_meta (tag, head_seq, item_count, total_bytes, updated_at)
         SELECT CAST(printf('%032d', i) AS BLOB), i, CASE WHEN i % 10 = 0 THEN 0 ELSE 1 END,
                CASE WHEN i % 10 = 0 THEN 0 ELSE 4096 END, 100000 + i FROM n;
         WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<{population})
         INSERT INTO source_meta (source_key, total_bytes)
         SELECT CAST(printf('k%031d', i) AS BLOB), 4096 FROM n;
         WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<{population})
         INSERT INTO items (tag, sha256, size, created_at, wire, source_key)
         SELECT CAST(printf('%032d', i) AS BLOB), CAST(printf('s%031d', i) AS BLOB),
                4096, 100000 + i, zeroblob(64), CAST(printf('k%031d', i) AS BLOB) FROM n;
         COMMIT;"
    )).unwrap();

    let (hot_tag, hot_sha, hot_src, idle_tag) = (vec![0x77u8; 32], vec![0x88u8; 32], vec![0x66u8; 32], vec![0x99u8; 32]);
    conn.execute("INSERT INTO tag_meta VALUES (?1, 999999, 3, 20000000, 50)", [&hot_tag]).unwrap();
    conn.execute("INSERT INTO tag_meta VALUES (?1, 10, 0, 0, 10)", [&idle_tag]).unwrap();
    conn.execute("INSERT INTO source_meta VALUES (?1, 4096)", [&hot_src]).unwrap();
    conn.execute("INSERT INTO items (tag, sha256, size, created_at, wire, source_key) VALUES (?1, ?2, 4096, 10, zeroblob(64), ?3)", params![hot_tag, hot_sha, hot_src]).unwrap();

    for (name, sql, values, expected_idx) in [
        ("dedup", SQL_DEDUP, vec![Value::Blob(hot_tag.clone()), Value::Blob(hot_sha)], "items_tag_sha256"),
        ("pull_items", SQL_PULL_ITEMS, vec![Value::Blob(hot_tag.clone()), Value::Integer(0), Value::Integer(256)], "items_tag_id"),
        ("tag_head", SQL_TAG_HEAD, vec![Value::Blob(hot_tag.clone())], "PRIMARY KEY"),
        ("ttl_expire", SQL_TTL_EXPIRE, vec![Value::Integer(50), Value::Integer(1024)], "items_created_at"),
        ("tag_ttl_expire", SQL_TAG_TTL_EXPIRE, vec![Value::Blob(hot_tag.clone()), Value::Integer(50), Value::Integer(1024)], "items_tag_created_at"),
        ("source_ttl_expire", SQL_SOURCE_TTL_EXPIRE, vec![Value::Blob(hot_src.clone()), Value::Integer(50), Value::Integer(1024)], "items_source_created_at"),
        ("source_bytes", SQL_SOURCE_BYTES, vec![Value::Blob(hot_src)], "PRIMARY KEY"),
        ("idle_tags", SQL_IDLE_TAGS, vec![Value::Integer(50), Value::Integer(1024)], "tag_meta_idle"),
        ("batch_heads", "SELECT tag, head_seq FROM tag_meta WHERE tag IN (?1, ?2)", vec![Value::Blob(hot_tag), Value::Blob(idle_tag)], "PRIMARY KEY"),
    ] {
        let plan: String = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap()
            .query_map(params_from_iter(&values), |r| r.get::<_, String>(3)).unwrap()
            .collect::<rusqlite::Result<Vec<_>>>().unwrap().join("; ");
        assert!(plan.contains("SEARCH") && plan.contains(expected_idx) && !plan.contains("TEMP"), "{name}: {plan}");
        let mut stmt = conn.prepare(sql).unwrap();
        stmt.query_map(params_from_iter(&values), |_| Ok(())).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
        assert_eq!((stmt.get_status(FullscanStep), stmt.get_status(Sort)), (0, 0), "{name}: vm={} plan={plan}", stmt.get_status(VmStep));
    }

    conn.execute_batch("DROP INDEX items_created_at").unwrap();
    let mut stmt = conn.prepare(SQL_TTL_EXPIRE).unwrap();
    stmt.query_map(params![50i64, 1024i64], |_| Ok(())).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
    assert!(stmt.get_status(FullscanStep) >= population as i32);
}

#[test]
fn carrier_store_ttl_gc_reopen_caps_and_source_key() {
    let t0 = 10_000_000u64;

    // 1. TTL expiry, idle-tag GC, dedup, high-bit after, and power-loss seq bump on reopen.
    let dir = tempfile::tempdir().unwrap();
    let cfg = StoreConfig { sf_disk: 16 << 20, sf_min_free: Some(0), sf_ttl: Duration::from_secs(3_600), ..Default::default() };
    let store = MailboxStore::open(Some(dir.path().to_path_buf()), cfg.clone()).unwrap();
    let (tag, blob1, blob2) = ([0x42u8; 32], vec![1u8; SF_BUCKETS[0]], vec![2u8; SF_BUCKETS[0]]);
    let (sha1, sha2) = (sha256(&blob1), sha256(&blob2));
    let r1 = store.put(&tag, &sha1, &blob1, t0, || true).unwrap();
    assert!(r1.is_new_tag && !r1.deduplicated && r1.seq == 1);
    assert!(store.put(&tag, &sha1, &blob1, t0 + 40 * 60_000, || true).unwrap().deduplicated);
    assert_eq!(store.maintain(t0 + 70 * 60_000).unwrap().expired_rows, 0);
    let r_ghost = store.put(&tag, &sha1, &blob1, t0 + 200 * 60_000, || true).unwrap();
    assert!(!r_ghost.deduplicated && r_ghost.seq > r1.seq);
    for after in [u64::MAX, (i64::MAX as u64) + 1] {
        let p = store.pull(&tag, after, 16).unwrap();
        assert!(p.items.is_empty() && !p.has_more && p.next_seq == after);
    }
    let t_exp = t0 + 300 * 60_000;
    assert_eq!((store.maintain(t_exp).unwrap().expired_rows, store.heads(&[tag]).unwrap()), (1, vec![(tag, r_ghost.seq)]));
    let t_gc = t_exp + 31 * 86_400 * 1_000;
    assert_eq!((store.maintain(t_gc).unwrap().gc_tags, store.heads(&[tag]).unwrap().is_empty()), (1, true));
    let r_after_gc = store.put(&tag, &sha2, &blob2, t_gc + 1_000, || true).unwrap();
    assert!(r_after_gc.is_new_tag && r_after_gc.seq > r_ghost.seq);
    drop(store);

    let reopened = MailboxStore::open(Some(dir.path().to_path_buf()), cfg.clone()).unwrap();
    assert!(reopened.put(&tag, &sha1, &blob1, t_gc + 2_000, || true).unwrap().seq >= r_after_gc.seq + POWER_LOSS_SEQ_BUMP);
    let dir_empty = tempfile::tempdir().unwrap();
    drop(MailboxStore::open(Some(dir_empty.path().to_path_buf()), cfg.clone()).unwrap());
    assert!(MailboxStore::open(Some(dir_empty.path().to_path_buf()), cfg).unwrap().put(&tag, &sha1, &blob1, t0, || true).unwrap().seq > POWER_LOSS_SEQ_BUMP);

    // 2. Global sf_disk, per-tag items/bytes, and per-source /32 + /48 caps return 507 without evicting unexpired rows.
    let dir = tempfile::tempdir().unwrap();
    let store = MailboxStore::open(Some(dir.path().to_path_buf()), StoreConfig { sf_disk: 4 << 20, sf_min_free: Some(0), sf_ttl: Duration::from_secs(3_600), tag_items: 3, tag_bytes: 2 << 20, max_source_bytes: Some(2 << 20), ..Default::default() }).unwrap();
    let src_a = store.source_key_for_ip("192.0.2.10".parse().unwrap());
    assert_eq!(src_a, store.source_key_for_ip("::ffff:192.0.2.10".parse().unwrap()));
    let src_v6 = store.source_key_for_ip("2001:db8:1:2::1".parse().unwrap());
    assert_eq!(src_v6, store.source_key_for_ip("2001:db8:1:99::99".parse().unwrap()));
    assert_ne!(src_v6, store.source_key_for_ip("2001:db8:2:1::1".parse().unwrap()));

    let ((t1, w1), (t2, w2), (t3, w3)) = (([1u8; 32], vec![1u8; SF_BUCKETS[4]]), ([2u8; 32], vec![2u8; SF_BUCKETS[4]]), ([3u8; 32], vec![3u8; SF_BUCKETS[4]]));
    let r1 = store.put_for_source(Some(&src_a), &t1, &sha256(&w1), &w1, t0, || true).unwrap();
    store.put_for_source(Some(&src_a), &t2, &sha256(&w2), &w2, t0 + 60_000, || true).unwrap();
    assert_eq!(store.source_live_bytes(&src_a).unwrap(), 2 << 20);

    let calls = AtomicUsize::new(0);
    let err = store.put_for_source(Some(&src_a), &t3, &sha256(&w3), &w3, t0 + 120_000, || { calls.fetch_add(1, Ordering::Relaxed); true }).unwrap_err();
    assert!(matches!(err, PutError::StorageFull { scope: FullScope::Source }) && calls.load(Ordering::Relaxed) == 0);
    assert_eq!(store.put_for_source(Some(&src_a), &t1, &sha256(&w1), &w1, t0 + 120_000, || panic!("dedup")).unwrap().seq, r1.seq);

    let (t4, w4, w5, w6) = ([4u8; 32], vec![4u8; SF_BUCKETS[4]], vec![5u8; SF_BUCKETS[4]], vec![6u8; SF_BUCKETS[0]]);
    store.put_for_source(Some(&src_v6), &t4, &sha256(&w4), &w4, t0 + 120_000, || true).unwrap();
    store.put_for_source(Some(&src_v6), &t4, &sha256(&w5), &w5, t0 + 120_000, || true).unwrap();
    assert_eq!(store.logical_bytes(), 4 << 20);
    assert!(matches!(store.put(&[6u8; 32], &sha256(&w6), &w6, t0 + 180_000, || panic!("full")), Err(PutError::StorageFull { scope: FullScope::Disk })));

    let t_rec = t0 + 3_600_000 + 70_000;
    let r3 = store.put_for_source(Some(&src_a), &t3, &sha256(&w3), &w3, t_rec, || { calls.fetch_add(1, Ordering::Relaxed); true }).unwrap();
    assert!(r3.is_new_tag && calls.load(Ordering::Relaxed) == 1);
    assert!(store.pull(&t2, 0, 10).unwrap().items.is_empty() && store.pull(&t1, 0, 10).unwrap().items.len() == 1);

    let tag_items_t = [0x99u8; 32];
    assert_eq!((store.maintain(t_rec + 2 * 3_600_000).unwrap().expired_rows, store.source_live_bytes(&src_a).unwrap()), (4, 0));
    for i in 0..3u8 {
        let w = vec![i; SF_BUCKETS[0]];
        store.put(&tag_items_t, &sha256(&w), &w, t_rec + 2 * 3_600_000 + u64::from(i) * 10, || true).unwrap();
    }
    let w_over = vec![9u8; SF_BUCKETS[0]];
    assert!(matches!(store.put(&tag_items_t, &sha256(&w_over), &w_over, t_rec + 2 * 3_600_000 + 50, || true), Err(PutError::StorageFull { scope: FullScope::Tag })));
    let db_path = store.db_path().unwrap().to_path_buf();
    drop(store);
    assert_eq!(Connection::open(&db_path).unwrap().query_row("SELECT COUNT(*) FROM source_meta", [], |r| r.get::<_, i64>(0)).unwrap(), 0);

    // 3. Startup capacity check, --sf-min-free hard floor, ram_only default disk, and source.key 0600 secret.
    let dir = tempfile::tempdir().unwrap();
    let (fs_free, fs_total) = lmk_serve::carrier::fs_space(dir.path()).unwrap();
    assert!(MailboxStore::open(Some(dir.path().to_path_buf()), StoreConfig { sf_disk: fs_total.saturating_add(1 << 20), sf_min_free: Some(0), ..Default::default() }).is_err());

    let cfg = StoreConfig { sf_disk: 16 << 20, sf_min_free: Some(0), ..Default::default() };
    let store = MailboxStore::open(Some(dir.path().to_path_buf()), cfg.clone()).unwrap();
    let key_path = store.source_key_path().unwrap();
    let secret = std::fs::read(&key_path).unwrap();
    assert_eq!(secret.len(), 32);
    #[cfg(unix)]
    assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&key_path).unwrap().permissions()) & 0o777, 0o600);
    let (ip4, ip6): (IpAddr, IpAddr) = ("203.0.113.7".parse().unwrap(), "2001:db8:feed:1::42".parse().unwrap());
    let (k4, k6) = (store.source_key_for_ip(ip4), store.source_key_for_ip(ip6));
    let legacy: [u8; 32] = Sha256::new().chain_update(b"letmeknow sf source v1\0").chain_update(store.store_epoch()).chain_update([4u8, 203, 0, 113, 7]).finalize().into();
    assert_ne!(k4, legacy);
    let seed_w = vec![1u8; SF_BUCKETS[0]];
    store.put_for_source(Some(&k6), &[1u8; 32], &sha256(&seed_w), &seed_w, t0, || true).unwrap();
    store.checkpoint().unwrap();
    let db_path = store.db_path().unwrap().to_path_buf();
    drop(store);
    assert!(!std::fs::read(&db_path).unwrap().windows(32).any(|w| w == secret.as_slice()));

    let reopened = MailboxStore::open(Some(dir.path().to_path_buf()), cfg).unwrap();
    assert_eq!((reopened.source_key_for_ip(ip4), reopened.source_key_for_ip(ip6)), (k4, k6));
    drop(reopened);

    if fs_total > fs_free.saturating_add(256 << 20) {
        let floored = MailboxStore::open(Some(dir.path().to_path_buf()), StoreConfig { sf_disk: 16 << 20, sf_min_free: Some(fs_total - (16 << 20)), ..Default::default() }).unwrap();
        let w2 = vec![2u8; SF_BUCKETS[0]];
        assert!(matches!(floored.put(&[2u8; 32], &sha256(&w2), &w2, t0 + 1_000, || panic!("floored")), Err(PutError::StorageFull { scope: FullScope::Disk })));
        assert!(floored.put(&[1u8; 32], &sha256(&seed_w), &seed_w, t0 + 1_000, || true).unwrap().deduplicated);
    }

    let (ram1, ram2) = (MailboxStore::open(None, StoreConfig { ram_only: true, ..Default::default() }).unwrap(), MailboxStore::open(None, StoreConfig { ram_only: true, ..Default::default() }).unwrap());
    assert_eq!((ram1.config().sf_disk, CarrierPolicy::ram_only_default().disk), (SF_RAM_DISK_DEFAULT, SF_RAM_DISK_DEFAULT));
    assert!(ram1.source_key_path().is_none() && ram1.source_key_for_ip(ip4) != ram2.source_key_for_ip(ip4));
}

#[test]
fn maintenance_shrinks_db_and_wal_under_concurrent_ro_pulls() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MailboxStore::open(Some(dir.path().to_path_buf()), StoreConfig { sf_disk: 256 << 20, sf_min_free: Some(0), sf_ttl: Duration::from_secs(3_600), ..Default::default() }).unwrap());
    let (tag, t0) = ([0x66u8; 32], 10_000_000u64);
    for i in 0u8..40 {
        let mut w = vec![i.wrapping_mul(17); SF_BUCKETS[4]];
        w[0] = i;
        store.put(&tag, &sha256(&w), &w, t0 + u64::from(i), || true).unwrap();
    }
    let (db_path, wal_path) = (store.db_path().unwrap().to_path_buf(), dir.path().join("carrier.db-wal"));
    let size = || std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0) + std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    let before = size();
    assert!(before >= (36 << 20));

    let stop = Arc::new(AtomicBool::new(false));
    let readers: Vec<_> = (0..2).map(|_| {
        let (s, stop) = (store.clone(), stop.clone());
        std::thread::spawn(move || while !stop.load(Ordering::Relaxed) { let _ = s.pull(&tag, 0, 4).unwrap(); std::thread::sleep(Duration::from_millis(5)); })
    }).collect();

    let after_ttl = t0 + 2 * 3_600_000;
    let mut vacuumed = false;
    for _ in 0..8 { vacuumed |= store.maintain(after_ttl).unwrap().vacuumed; std::thread::sleep(Duration::from_millis(10)); }
    stop.store(true, Ordering::Relaxed);
    for r in readers { r.join().unwrap(); }
    for _ in 0..3 { vacuumed |= store.maintain(after_ttl).unwrap().vacuumed; }
    let after = size();
    assert!(vacuumed && after < (4 << 20), "before={before}, after={after}");
}

// ============================================================================
// Plane 2 H2 flow-control, zero-window RST_STREAM, quotas, headroom & 507
// ============================================================================

#[tokio::test(flavor = "multi_thread")]
async fn h2_stalled_pull_resets_only_its_stream_while_membership_append_succeeds() {
    let srv = TestServer::start(false, |cfg, _| {
        cfg.carrier = Some(CarrierPolicy { pull_chunk_stall: Duration::from_millis(300), pull_resp_timeout: Duration::from_secs(2), bytes_at_once: 6 << 20, ..CarrierPolicy::ram_only_default() });
    }).await;
    let (keys, big_wire, sig) = signed_bucket(0xc5, 5); // 4 MiB
    assert_eq!(srv.sf_put(&srv.client(), &keys, sig, big_wire).await.status(), 200);

    let (mut sender, conn_task) = srv.h2(Some(64 << 10), Some(2 << 20)).await;
    let pull_body = serde_json::to_vec(&PullRequest { tag: hex::encode(keys.tag), after: 0, limit: 16 }).unwrap();
    let mut stalled = h2_send(&mut sender, Method::POST, "/sf/1/pull", pull_body.clone()).await;
    assert_eq!(stalled.status(), 200);

    let r1 = h2_send(&mut sender, Method::POST, APPEND, append_json(11, b"during-stall")).await;
    assert_eq!(r1.status(), 200);
    assert!(matches!(serde_json::from_slice::<Answer<Appended>>(&r1.into_body().collect().await.unwrap().to_bytes()).unwrap(), Answer::Ok(_)));

    tokio::time::sleep(Duration::from_millis(650)).await;
    assert!(timeout(Duration::from_secs(5), stalled.body_mut().collect()).await.unwrap().is_err());

    let r2 = h2_send(&mut sender, Method::POST, APPEND, append_json(11, b"after-reset")).await;
    let Answer::Ok(app) = serde_json::from_slice::<Answer<Appended>>(&r2.into_body().collect().await.unwrap().to_bytes()).unwrap() else { panic!() };
    assert_eq!(app.head.length, 2);

    let fresh = h2_send(&mut sender, Method::POST, "/sf/1/pull", pull_body).await;
    assert!(fresh.status() == 200 && fresh.into_body().collect().await.unwrap().to_bytes().len() > (4 << 20));
    drop(sender);
    conn_task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn carrier_disk_exhaustion_507_scopes_and_membership_isolation() {
    // 1. max_source_bytes: Some(0) disables source cap; global disk cap emits X-Lmk-Full: disk without affecting membership.
    let srv = TestServer::start(false, |cfg, _| {
        cfg.carrier = Some(CarrierPolicy { disk: 3 << 20, min_free: Some(0), max_source_bytes: Some(0), ..CarrierPolicy::ram_only_default() });
    }).await;
    let client = srv.client_ip(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    for seed in [0xc1u8, 0xc2, 0xc3] {
        let (k, w, s) = signed_bucket(seed, 4);
        assert_eq!(srv.sf_put(&client, &k, s, w).await.status(), 200);
    }
    let keys = CarrierKeys::from_ikm(&[0x57; 32]);
    let flood = tokio::spawn({
        let (c, base, k) = (client.clone(), srv.base.clone(), keys);
        async move {
            for i in 0u8..16 {
                let w = vec![i; SF_BUCKETS[0]];
                let r = sf_put(&c, &base, &k, sign_put(&k.write_sk, &k.tag, &w), w).await;
                assert_507(&r, "disk");
                assert!(r.text().await.unwrap().contains("storage_full"));
            }
            16usize
        }
    });
    for i in 0u8..16 {
        let r = client.post(format!("{}{APPEND}", srv.base)).body(append_json(0x21, &[i; 64])).send().await.unwrap();
        assert!(r.status() == 200 && matches!(resp_json::<Answer<Appended>>(r).await, Answer::Ok(_)));
    }
    let Answer::Ok(p) = resp_json::<Answer<Page>>(client.post(format!("{}/membership/6/read", srv.base)).body(read_json(0x21)).send().await.unwrap()).await else { panic!() };
    assert_eq!((p.entries.len(), flood.await.unwrap()), (16, 16));
    drop(srv);

    // 2. On-disk carrier: X-Lmk-Full: tag & source, dedup at cap, ::1 isolation, source.key & no raw IPs.
    let srv = TestServer::start(false, |cfg, _| {
        cfg.carrier = Some(CarrierPolicy { disk: 16 << 20, min_free: Some(0), tag_bytes: 1 << 20, max_source_bytes: Some(2 << 20), ..CarrierPolicy::default() });
    }).await;
    let (v4, v6) = (srv.client_ip(Some(IpAddr::V4(Ipv4Addr::LOCALHOST))), srv.client_ip(Some(IpAddr::V6(Ipv6Addr::LOCALHOST))));
    let (k1, w1, s1) = signed_bucket(0xa1, 4);
    let r1 = srv.sf_put(&v4, &k1, s1, w1.clone()).await;
    assert_eq!(r1.status(), 200);
    let r1_json: PutResponse = resp_json(r1).await;
    let w1b = vec![0xb1; SF_BUCKETS[4]];
    assert_507(&srv.sf_put(&v4, &k1, sign_put(&k1.write_sk, &k1.tag, &w1b), w1b).await, "tag");

    let ((k2, w2, s2), (k3, w3, s3), (k4, w4, s4)) = (signed_bucket(0xa2, 4), signed_bucket(0xa3, 4), signed_bucket(0xa4, 4));
    assert_eq!(srv.sf_put(&v4, &k2, s2, w2).await.status(), 200);
    assert_507(&srv.sf_put(&v4, &k3, s3, w3).await, "source");
    assert_eq!(resp_json::<PutResponse>(srv.sf_put(&v4, &k1, s1, w1).await).await, r1_json);
    assert_eq!(srv.sf_put(&v6, &k4, s4, w4).await.status(), 200);

    assert_eq!(std::fs::read(srv.state.join("source.key")).unwrap().len(), 32);
    let conn = Connection::open_with_flags(srv.state.join("carrier.db"), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let rows: Vec<(Vec<u8>, i64)> = conn.prepare("SELECT source_key, total_bytes FROM source_meta ORDER BY total_bytes DESC").unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
    assert_eq!((rows.len(), rows[0].1 as u64, rows[1].1 as u64), (2, 2 << 20, 1 << 20));
    for (src_key, _) in &rows { assert!(src_key.len() == 32 && !src_key.windows(4).any(|w| w == [127, 0, 0, 1])); }
}

#[tokio::test(flavor = "multi_thread")]
async fn put_watch_rate_quotas_concurrency_and_stalled_408() {
    for (use_good_sig, expected_initial) in [(false, 403u16), (true, 200u16)] {
        let srv = TestServer::start(false, |cfg, _| {
            cfg.carrier = Some(CarrierPolicy { puts_per_minute: 3, ..CarrierPolicy::ram_only_default() });
        }).await;
        let client = srv.client();
        let (keys, wire, mut sig) = signed_bucket(0x61, 0);
        if !use_good_sig { sig[0] ^= 0xff; }
        for _ in 0..3 { assert_eq!(srv.sf_put(&client, &keys, sig, wire.clone()).await.status().as_u16(), expected_initial); }
        let throttled = srv.sf_put(&client, &keys, sig, wire).await;
        assert!(throttled.status() == 429 && throttled.headers().contains_key("retry-after"));
    }

    let srv = TestServer::start(false, |cfg, _| {
        cfg.carrier = Some(CarrierPolicy { watches_per_source: 2, watches_total: 3, watches_per_minute: 4, ..CarrierPolicy::ram_only_default() });
    }).await;
    let (v4, v6) = (srv.client_ip(Some(IpAddr::V4(Ipv4Addr::LOCALHOST))), srv.client_ip(Some(IpAddr::V6(Ipv6Addr::LOCALHOST))));
    let url = format!("{}/sf/1/watch", srv.base);
    let long_w = serde_json::to_vec(&WatchRequest { tags: vec![WatchTag { tag: hex::encode([0x19u8; 32]), after: 0 }], timeout_ms: 5_000 }).unwrap();
    let mut held: Vec<_> = (0..2).map(|_| {
        let (c, u, b) = (v4.clone(), url.clone(), long_w.clone());
        tokio::spawn(async move { c.post(u).body(b).send().await.unwrap().status() })
    }).collect();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(v4.post(&url).body(long_w.clone()).send().await.unwrap().status(), 429);
    held.push(tokio::spawn({ let (c, u, b) = (v6.clone(), url.clone(), long_w.clone()); async move { c.post(u).body(b).send().await.unwrap().status() } }));
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(v6.post(&url).body(long_w).send().await.unwrap().status(), 503);
    for h in held { h.abort(); }
    tokio::time::sleep(Duration::from_millis(40)).await;
    for _ in 0..2 { assert_eq!(srv.sf_watch(&v6, &[0x44; 32], 0, 0).await.status(), 200); }
    let r429 = srv.sf_watch(&v6, &[0x44; 32], 0, 0).await;
    assert!(r429.status() == 429 && r429.headers().contains_key("retry-after"));
    drop(srv);

    // Stalled watch & slow-trickle PUT abort with 408 and charge per-minute quotas.
    let srv = TestServer::start(false, |cfg, _| {
        cfg.carrier = Some(CarrierPolicy {
            watches_per_source: 1, watches_total: 1, watches_per_minute: 3, watch_body_timeout: Duration::from_millis(200),
            puts_per_minute: 2, put_req_timeout: Duration::from_millis(350), put_chunk_stall: Duration::from_millis(150),
            ..CarrierPolicy::ram_only_default()
        });
    }).await;
    let client = srv.client_ip(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let mut stalled_w = Vec::new();
    for _ in 0..2 {
        let mut tls = srv.tls_h1("127.0.0.1").await;
        tls.write_all(b"POST /sf/1/watch HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 64\r\nConnection: close\r\n\r\n").await.unwrap();
        stalled_w.push(tls);
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!((srv.sf_watch(&client, &[0x55; 32], 0, 0).await.status().as_u16(), srv.sf_watch(&client, &[0x55; 32], 0, 0).await.status().as_u16()), (200, 429));
    assert_stalled_408(stalled_w).await;

    let (keys, wire, sig) = signed_bucket(0x91, 4); // 1 MiB
    let (mut reader, mut writer) = tokio::io::split(srv.tls_h1("127.0.0.1").await);
    let hdr = format!("POST /sf/1/put HTTP/1.1\r\nHost: localhost\r\n{HEADER_TAG}: {}\r\n{HEADER_PK}: {}\r\n{HEADER_SIG}: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", hex::encode(keys.tag), hex::encode(keys.write_pk), hex::encode(sig), wire.len());
    writer.write_all(hdr.as_bytes()).await.unwrap();
    let trickle = tokio::spawn(async move {
        for _ in 0..20 {
            if writer.write_all(&[0u8]).await.is_err() { break; }
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
    });
    let mut rbuf = Vec::new();
    let _ = timeout(Duration::from_secs(3), reader.read_to_end(&mut rbuf)).await.expect("trickle PUT hung");
    trickle.abort();
    assert!(String::from_utf8_lossy(&rbuf).starts_with("HTTP/1.1 408"));
    assert_eq!((srv.sf_put(&client, &keys, sig, wire.clone()).await.status().as_u16(), srv.sf_put(&client, &keys, sig, wire).await.status().as_u16()), (200, 429));
}

/// Uses single-thread Tokio runtime + fixed injectable clock so `pull_bytes_per_minute` never crosses a minute boundary.
#[tokio::test]
async fn pull_503_refuses_without_uncharged_sqlite_read_amplification() {
    let _clock = ClockResetGuard;
    lmk_proto::clock::set(|| 60_000_000);

    let (keys, big_wire, big_sig) = signed_bucket(0xd2, 5); // 4 MiB
    let (small_keys, small_wire, small_sig) = signed_bucket(0xd3, 0); // 4 KiB
    {
        let store = MailboxStore::open(None, StoreConfig { ram_only: true, ..Default::default() }).unwrap();
        let big_seq = store.put(&keys.tag, &sha256(&big_wire), &big_wire, 1_000, || true).unwrap().seq;
        let small_seq = store.put(&small_keys.tag, &sha256(&small_wire), &small_wire, 1_000, || true).unwrap().seq;
        assert!(matches!(store.pull_encoded(&keys.tag, 0, 16, 2 << 20).unwrap(), PullEncoded::NoHeadroom));
        let PullEncoded::Ready(enc) = store.pull_encoded(&keys.tag, 0, 16, 5 << 20).unwrap() else { panic!() };
        let (ns, hm, items) = decode_pull_response(&enc).unwrap();
        assert_eq!((ns, hm, items.len(), items[0].0, items[0].1.len()), (big_seq, false, 1, big_seq, big_wire.len()));
        let PullEncoded::Ready(s_enc) = store.pull_encoded(&small_keys.tag, 0, 16, 2 << 20).unwrap() else { panic!() };
        assert_eq!(decode_pull_response(&s_enc).unwrap().0, small_seq);
    }

    let srv = TestServer::start(false, |cfg, _| {
        cfg.carrier = Some(CarrierPolicy { bytes_at_once: 6 << 20, pull_bytes_per_minute: 9 << 20, pull_chunk_stall: Duration::from_secs(10), pull_resp_timeout: Duration::from_secs(20), ..CarrierPolicy::ram_only_default() });
    }).await;
    let client = srv.client_ip(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert_eq!(srv.sf_put(&client, &keys, big_sig, big_wire).await.status(), 200);
    assert_eq!(srv.sf_put(&client, &small_keys, small_sig, small_wire).await.status(), 200);

    let (mut sender, conn_task) = srv.h2(Some(64 << 10), Some(2 << 20)).await;
    let big_pull = serde_json::to_vec(&PullRequest { tag: hex::encode(keys.tag), after: 0, limit: 16 }).unwrap();
    let stalled = h2_send(&mut sender, Method::POST, "/sf/1/pull", big_pull).await;
    assert_eq!(stalled.status(), 200);

    for _ in 0..8 { assert_eq!(srv.sf_pull(&client, &keys.tag, 0, 16).await.status(), 503); }
    let small_ok = srv.sf_pull(&client, &small_keys.tag, 0, 16).await;
    assert_eq!(small_ok.status(), 200);
    let _ = small_ok.bytes().await.unwrap();

    drop((stalled, sender));
    conn_task.abort();
    tokio::time::sleep(Duration::from_millis(80)).await;

    for _ in 0..2 {
        let r = srv.sf_pull(&client, &keys.tag, 0, 16).await;
        assert_eq!(r.status(), 200);
        let _ = r.bytes().await.unwrap();
    }
    assert_eq!(srv.sf_pull(&client, &keys.tag, 0, 16).await.status(), 429);
}

#[tokio::test]
async fn storage_full_507_refunds_put_bytes_day_and_never_escalates_to_429() {
    let srv = TestServer::start(false, |cfg, _| {
        cfg.carrier = Some(CarrierPolicy {
            max_source_bytes: Some(256 << 10),
            put_bytes_per_day: 512 << 10,
            ..CarrierPolicy::ram_only_default()
        });
    })
    .await;
    let client = srv.client_ip(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let (k1, w1, s1) = signed_bucket(0xe1, 3); // 256 KiB fills max_source_bytes
    assert_eq!(srv.sf_put(&client, &k1, s1, w1).await.status(), 200);

    // Repeated 256 KiB retries must keep returning 507 (never burning put_bytes_day into 429).
    let (k2, w2, s2) = signed_bucket(0xe2, 3); // 256 KiB
    for i in 0..5 {
        let resp = srv.sf_put(&client, &k2, s2, w2.clone()).await;
        assert_eq!(resp.status(), 507, "retry {i} must stay 507, not escalate to 429");
        assert_eq!(resp.headers().get("x-lmk-full").and_then(|v| v.to_str().ok()), Some("source"));
    }
}
