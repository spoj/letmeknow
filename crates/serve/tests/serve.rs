use std::{
    net::{Ipv4Addr, TcpListener},
    path::Path,
    sync::Arc,
    time::Duration,
};

use ed25519_dalek::{Signature, VerifyingKey};
use lmk_membership::client::ServeClient;
use lmk_proto::{
    Bytes,
    directory::Directory,
    head,
    membership::{
        Answer, Append, Appended, Heads, Known, Moved, Page, Read, Refusal, refusal_message,
    },
    sf::{
        CarrierKeys, HEADER_PK, HEADER_SIG, HEADER_TAG, PullRequest, SF_KIND_HELD_INLINE,
        WatchRequest, WatchTag, seal_v1, sign_put,
    },
};
use lmk_serve::{Certificate, ServeConfig, serve, serve_with_shutdown};
use rustls::pki_types::{CertificateDer, ServerName};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn client_tls_config(cert: &CertificateDer<'static>, alpn: &[&[u8]]) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    config
}

async fn tls_connect(
    host: &str,
    port: u16,
    cert: &CertificateDer<'static>,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    tls_over(TcpStream::connect((host, port)).await.unwrap(), cert).await
}

async fn tls_over(
    tcp: TcpStream,
    cert: &CertificateDer<'static>,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let config = client_tls_config(cert, &[b"http/1.1"]);
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap()
}

async fn https_raw(host: &str, port: u16, cert: &CertificateDer<'static>, request: &[u8]) -> String {
    let mut tls = tls_connect(host, port, cert).await;
    tls.write_all(request).await.unwrap();
    let mut response = Vec::new();
    let _ = tls.read_to_end(&mut response).await;
    String::from_utf8(response).unwrap()
}

async fn https_get(port: u16, cert: &CertificateDer<'static>, path: &str, headers: &str) -> String {
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{headers}\r\n");
    https_raw("127.0.0.1", port, cert, request.as_bytes()).await
}

async fn http_get(port: u16, request: &str) -> String {
    let mut tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    tcp.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    tcp.read_to_string(&mut response).await.unwrap();
    response
}

/// A service initialized in `state`, with a certificate for localhost and free ports.
fn configure(state: &Path) -> (ServeConfig, CertificateDer<'static>) {
    lmk_membership::store::Store::initialize(state).unwrap();
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(state.join("cert.pem"), ck.cert.pem()).unwrap();
    std::fs::write(state.join("key.pem"), ck.signing_key.serialize_pem()).unwrap();

    let mut config = ServeConfig::new("localhost", state);
    config.https_port = free_port();
    config.http_port = Some(free_port());
    config.certificate = Certificate::Files {
        chain: state.join("cert.pem"),
        key: state.join("key.pem"),
    };
    (config, ck.cert.der().clone())
}

async fn wait_for_https(port: u16) {
    for _ in 0..50 {
        if TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_membership_and_carrier_without_frontend_or_relay() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let (config, cert) = configure(&state);
    let (https, http) = (config.https_port, config.http_port.unwrap());
    let service = config.service().unwrap();
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    for path in [
        "/",
        "/i",
        "/index.html",
        "/app.js",
        "/sw.js",
        "/membership",
        "/relay",
        "/missing.js",
    ] {
        let response = https_get(https, &cert, path, "").await;
        assert!(response.starts_with("HTTP/1.1 404"), "{path}: {response}");
    }
    let ping = https_get(https, &cert, "/ping", "").await;
    assert!(ping.starts_with("HTTP/1.1 200"), "{ping}");

    let lmk_proto::group::Service::Serve { key, .. } = &service else {
        unreachable!()
    };
    let health = https_get(https, &cert, "/health", "").await;
    assert!(health.starts_with("HTTP/1.1 200"), "{health}");
    let health_json: serde_json::Value =
        serde_json::from_str(health.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(health_json["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(health_json["membership"], hex::encode(&key.0));
    assert_eq!(health_json["roles"]["membership"], true);
    assert_eq!(health_json["roles"]["carrier"], true);

    let directory = https_get(https, &cert, "/.well-known/letmeknow.json", "").await;
    assert!(
        directory.starts_with("HTTP/1.1 200")
            && directory
                .to_lowercase()
                .contains("content-type: application/json"),
        "{directory}"
    );
    let directory = Directory::parse(directory.split_once("\r\n\r\n").unwrap().1.as_bytes()).unwrap();
    assert_eq!(directory.key.to_vec(), key.0);
    assert_eq!(directory.carriers, vec![format!("https://localhost:{https}")]);

    // Port 80 redirects all paths (including /generate_204) to HTTPS without x-iroh-response.
    let portal = http_get(
        http,
        "GET /generate_204 HTTP/1.1\r\nHost: localhost\r\nX-Iroh-Challenge: abc\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        portal.starts_with("HTTP/1.1 301")
            && !portal.to_lowercase().contains("x-iroh-response")
            && portal
                .to_lowercase()
                .contains(&format!("location: https://localhost:{https}/generate_204")),
        "{portal}"
    );

    let moved = http_get(
        http,
        "GET /i?x HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        moved
            .to_lowercase()
            .contains(&format!("location: https://localhost:{https}/i?x")),
        "{moved}"
    );

    let tls = client_tls_config(&cert, &[b"h2", b"http/1.1"]);
    let http = reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .no_proxy()
        .build()
        .unwrap();
    let post: lmk_membership::client::Post = Arc::new(move |_: String, route, body| {
        let http = http.clone();
        Box::pin(async move {
            let domain = format!("localhost:{https}");
            let mut response = http
                .post(format!("https://{domain}{route}"))
                .body(body)
                .timeout(Duration::from_secs(30))
                .send()
                .await?;
            let status = response.status().as_u16();
            if status != 200 {
                return lmk_membership::client::answered(&domain, status, Vec::new());
            }
            if let Some(cl) = response.content_length()
                && cl > lmk_proto::membership::MAX_BODY as u64
            {
                anyhow::bail!("the membership service at {domain} sent more than a reply may be");
            }
            let mut reply = Vec::new();
            while let Some(chunk) = response.chunk().await? {
                if reply.len().saturating_add(chunk.len()) > lmk_proto::membership::MAX_BODY {
                    anyhow::bail!("the membership service at {domain} sent more than a reply may be");
                }
                reply.extend_from_slice(&chunk);
            }
            lmk_membership::client::answered(&domain, status, reply)
        })
    });
    let client = ServeClient::for_service(post, &service, false).unwrap();
    tokio::time::timeout(
        Duration::from_secs(10),
        client.append(&[7; 32], &[b"commit".to_vec()]),
    )
    .await
    .unwrap()
    .unwrap();
    let lmk_proto::group::Service::Serve { key, .. } = &service else {
        unreachable!()
    };
    let key: [u8; 32] = key.0.as_slice().try_into().unwrap();
    let page = client
        .read(
            &[7; 32],
            &lmk_membership::Frontier::empty(key, lmk_proto::head::reference(&key, &[7; 32])),
        )
        .await
        .unwrap();
    assert_eq!(page.entries[0].0, b"commit");
    let heads = client.heads(&[[7; 32]]).await.unwrap();
    let head = heads[0].as_ref().unwrap();
    assert_eq!((head.length, head.hash), (page.head.length, page.head.hash));

    server.abort();
}

const APPEND: &str = "/membership/6/append";

fn append_json(capability: u8, entry: &[u8]) -> Vec<u8> {
    serde_json::to_vec(&Append {
        capability: [capability; 32],
        entries: vec![Bytes(entry.to_vec())],
    })
    .unwrap()
}

fn post(path: &str, origin: Option<&str>, body: &[u8]) -> Vec<u8> {
    let origin = origin.map(|o| format!("Origin: {o}\r\n")).unwrap_or_default();
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\n{origin}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    [head.as_bytes(), body].concat()
}

fn answer<T: DeserializeOwned>(response: &str) -> Answer<T> {
    serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn membership_refuses_what_pages_send() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let (config, cert) = configure(&state);
    let (https, service) = (config.https_port, config.service().unwrap());
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;
    let lmk_proto::group::Service::Serve { key, .. } = &service else {
        unreachable!()
    };
    let key = VerifyingKey::from_bytes(key.0.as_slice().try_into().unwrap()).unwrap();

    let response = https_raw("127.0.0.1", https, &cert, &post(APPEND, None, &append_json(7, b"one"))).await;
    assert!(
        response.starts_with("HTTP/1.1 200")
            && !response.to_lowercase().contains("access-control-allow-origin"),
        "{response}"
    );
    let Answer::Ok(appended) = answer::<Appended>(&response) else {
        panic!("{response}")
    };
    assert!(appended.head.verify(&key));

    let response = https_raw(
        "127.0.0.1",
        https,
        &cert,
        &post(APPEND, Some("https://letmeknow.dev"), &append_json(8, b"x")),
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    let read = serde_json::to_vec(&Read {
        capability: [8; 32],
        after: 0,
    })
    .unwrap();
    let response = https_raw("127.0.0.1", https, &cert, &post("/membership/6/read", None, &read)).await;
    let Answer::Ok(page) = answer::<Page>(&response) else {
        panic!("{response}")
    };
    assert!(page.entries.is_empty(), "a page appended");

    let response = https_raw(
        "127.0.0.1",
        https,
        &cert,
        b"GET /membership/6/read HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 405"), "{response}");
    let response = https_raw(
        "127.0.0.1",
        https,
        &cert,
        &post("/membership/2/append", None, &append_json(7, b"x")),
    )
    .await;
    assert!(
        response.starts_with("HTTP/1.1 404"),
        "{response}"
    );

    // Non-GET/HEAD and CONNECT requests on /ping, /health, and /.well-known/letmeknow.json return 405.
    for path in ["/ping", "/health", "/.well-known/letmeknow.json"] {
        let head_resp = https_raw(
            "127.0.0.1",
            https,
            &cert,
            format!("HEAD {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await;
        assert!(head_resp.starts_with("HTTP/1.1 200"), "HEAD {path}: {head_resp}");

        let post_resp = https_raw("127.0.0.1", https, &cert, &post(path, None, b"{}")).await;
        assert!(
            post_resp.starts_with("HTTP/1.1 405") && post_resp.to_lowercase().contains("allow: get, head"),
            "POST {path}: {post_resp}"
        );
    }
    for path in ["/ping", "/health"] {
        let connect_resp = https_raw(
            "127.0.0.1",
            https,
            &cert,
            format!("CONNECT {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await;
        assert!(connect_resp.starts_with("HTTP/1.1 405"), "CONNECT {path}: {connect_resp}");
    }

    let response = https_raw("127.0.0.1", https, &cert, &post(APPEND, None, b"not json")).await;
    let Answer::<()>::Refused { refusal, sig } = answer(&response) else {
        panic!("{response}")
    };
    assert!(matches!(refusal, Refusal::Policy));
    assert!(
        Signature::from_slice(&sig.0)
            .is_ok_and(|sig| key.verify_strict(&refusal_message(Refusal::Policy, b"not json"), &sig).is_ok())
    );
    server.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn stalled_handshakes_are_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let (config, _) = configure(&state);
    let https = config.https_port;
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    let mut silent = TcpStream::connect((Ipv4Addr::LOCALHOST, https))
        .await
        .unwrap();
    let mut rest = Vec::new();
    assert!(
        timeout(Duration::from_secs(14), silent.read_to_end(&mut rest))
            .await
            .is_ok(),
        "a silent handshake was kept open"
    );
    server.abort();
}

/// A connection to port 80 that sends no request is dropped, as a stalled handshake is.
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_connection_to_port_80_is_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let (config, _) = configure(&state);
    let (https, http) = (config.https_port, config.http_port.unwrap());
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    let mut silent = TcpStream::connect((Ipv4Addr::LOCALHOST, http))
        .await
        .unwrap();
    let mut rest = Vec::new();
    assert!(
        timeout(Duration::from_secs(14), silent.read_to_end(&mut rest))
            .await
            .is_ok(),
        "a silent connection was kept open"
    );
    server.abort();
}

/// Reads one HTTP response whose body has a `content-length`.
async fn response(tls: &mut tokio_rustls::client::TlsStream<TcpStream>) -> String {
    let mut bytes = Vec::new();
    loop {
        let mut chunk = [0; 4096];
        let n = tls.read(&mut chunk).await.unwrap();
        assert!(n > 0, "the connection closed");
        bytes.extend_from_slice(&chunk[..n]);
        let text = String::from_utf8_lossy(&bytes).to_string();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let length = head
                .lines()
                .find_map(|line| {
                    line.to_lowercase()
                        .strip_prefix("content-length: ")
                        .map(|n| n.parse::<usize>().unwrap())
                })
                .unwrap();
            if body.len() >= length {
                return text;
            }
        }
    }
}

/// A connection waits for its next request longer than a stalled handshake: a session's requests keep one connection.
#[tokio::test(flavor = "multi_thread")]
async fn an_idle_connection_is_kept_for_its_next_request() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let (config, cert) = configure(&state);
    let https = config.https_port;
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    let mut tls = tls_connect("127.0.0.1", https, &cert).await;
    let health = b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n";
    tls.write_all(health).await.unwrap();
    assert!(response(&mut tls).await.starts_with("HTTP/1.1 200"));
    tokio::time::sleep(Duration::from_secs(12)).await;
    tls.write_all(health).await.unwrap();
    assert!(response(&mut tls).await.starts_with("HTTP/1.1 200"));
    server.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn one_address_at_once_does_not_refuse_another() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let (config, cert) = configure(&state);
    let https = config.https_port;
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    let mut stalled = Vec::new();
    for _ in 0..8 {
        let mut tls = tls_connect("127.0.0.1", https, &cert).await;
        tls.write_all(
            format!("POST {APPEND} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        stalled.push(tls);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let response = https_raw("127.0.0.1", https, &cert, &post(APPEND, None, &append_json(1, b"x"))).await;
    assert!(response.starts_with("HTTP/1.1 503"), "{response}");
    let response = https_raw("::1", https, &cert, &post(APPEND, None, &append_json(2, b"x"))).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    server.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_answer_that_does_not_drain_closes_its_connection() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let (config, cert) = configure(&state);
    // Stored before the service starts: a slow runner's upload of it could outlast the service's body timeout.
    let store = lmk_membership::store::Store::open(&state).unwrap();
    store
        .append(
            &store.log(&[3; 32]),
            &[Bytes(vec![1; 1 << 20]), Bytes(vec![2; 1 << 20])],
        )
        .unwrap();
    drop(store);
    let https = config.https_port;
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    let read = post(
        "/membership/6/read",
        None,
        &serde_json::to_vec(&Read {
            capability: [3; 32],
            after: 0,
        })
        .unwrap(),
    );
    let page = https_raw("127.0.0.1", https, &cert, &read).await.len();

    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    socket.set_recv_buffer_size(4 << 10).unwrap();
    socket
        .connect(&std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, https)).into())
        .unwrap();
    socket.set_nonblocking(true).unwrap();
    let tls = tls_over(TcpStream::from_std(socket.into()).unwrap(), &cert).await;
    let (mut reader, mut writer) = tokio::io::split(tls);
    let pipelined = String::from_utf8(read)
        .unwrap()
        .replace("Connection: close\r\n", "")
        .repeat(8);
    writer.write_all(pipelined.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(35)).await;
    let mut received = Vec::new();
    let _ = timeout(Duration::from_secs(20), reader.read_to_end(&mut received))
        .await
        .expect("the stalled connection was kept open");
    assert!(received.len() < 8 * page, "{} of {}", received.len(), 8 * page);
    server.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_idle_connection_is_kept_after_a_membership_answer_drained() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let (config, cert) = configure(&state);
    let https = config.https_port;
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    let mut tls = tls_connect("127.0.0.1", https, &cert).await;
    let heads = String::from_utf8(post(
        "/membership/6/heads",
        None,
        &serde_json::to_vec(&Heads { logs: vec![] }).unwrap(),
    ))
    .unwrap()
    .replace("Connection: close\r\n", "");
    let ping = b"GET /ping HTTP/1.1\r\nHost: localhost\r\n\r\n";
    tls.write_all(heads.as_bytes()).await.unwrap();
    assert!(response(&mut tls).await.starts_with("HTTP/1.1 200"));
    // Stay within the 20 s HTTP/1.1 HEADERS idle timeout using `/ping` (which uses `full_body`
    // and never touches `h1_deadline`) while crossing the 30 s `DRAIN` horizon of the first answer.
    for _ in 0..2 {
        tokio::time::sleep(Duration::from_secs(12)).await;
        tls.write_all(ping).await.unwrap();
        assert!(response(&mut tls).await.starts_with("HTTP/1.1 200"));
    }
    tokio::time::sleep(Duration::from_secs(8)).await;
    tls.write_all(heads.as_bytes()).await.unwrap();
    assert!(response(&mut tls).await.starts_with("HTTP/1.1 200"));
    server.abort();
}

/// The journal a service keeps, which an operator's unit writes at its level, as the service's own log lines.
#[derive(Clone, Default)]
struct Journal(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Journal {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The forms a secret's bytes take in a log line: hex, base64url, and Debug's list of numbers.
fn forms(bytes: &[u8]) -> Vec<String> {
    use base64::Engine;
    vec![
        hex::encode(bytes),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes),
        format!("{bytes:?}"),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn the_journal_holds_no_addresses_keys_or_capabilities() {
    let journal = Journal::default();
    let writer = journal.clone();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(
            "info,lmk_membership=trace,lmk_serve=trace",
        ))
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .init();
    tracing::info!("the control line");
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let (config, cert) = configure(&state);
    let https = config.https_port;
    let service = config.service().unwrap();
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;
    let lmk_proto::group::Service::Serve { key, .. } = &service else {
        unreachable!()
    };
    let key: [u8; 32] = key.0.as_slice().try_into().unwrap();
    let capability = [7u8; 32];

    // Exercise Plane 1 routes.
    let append = post(APPEND, None, &append_json(7, b"one"));
    assert!(
        https_raw("127.0.0.1", https, &cert, &append)
            .await
            .starts_with("HTTP/1.1 200")
    );
    let read = serde_json::to_vec(&Read {
        capability,
        after: 0,
    })
    .unwrap();
    assert!(
        https_raw("127.0.0.1", https, &cert, &post("/membership/6/read", None, &read))
            .await
            .starts_with("HTTP/1.1 200")
    );
    let heads = serde_json::to_vec(&Heads {
        logs: vec![Known(capability, 0)],
    })
    .unwrap();
    let response = https_raw("127.0.0.1", https, &cert, &post("/membership/6/heads", None, &heads)).await;
    let Answer::<Moved>::Ok(moved) = answer(&response) else {
        panic!("{response}")
    };
    assert_eq!(moved.heads.len(), 1);

    // Exercise Plane 2 routes (/sf/1/{put,pull,watch}) including dedup and bad-sig rejection.
    let carrier_keys = CarrierKeys::from_ikm(&[0x5a; 32]);
    let wire = seal_v1(
        &carrier_keys.tag,
        &carrier_keys.outer_aead_key,
        &carrier_keys.nonce_key,
        SF_KIND_HELD_INLINE,
        b"super-secret-carrier-payload",
    )
    .unwrap();
    let wire_sha: [u8; 32] = Sha256::digest(&wire).into();
    let sig = sign_put(&carrier_keys.write_sk, &carrier_keys.tag, &wire);
    let mut bad_sig = sig;
    bad_sig[0] ^= 0xff;

    let tls = client_tls_config(&cert, &[b"h2", b"http/1.1"]);
    let http = reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .no_proxy()
        .build()
        .unwrap();
    let base = format!("https://localhost:{https}");

    // Valid put + idempotent dedup put + rejected bad-sig put.
    for (s, expected) in [(sig, 200), (sig, 200), (bad_sig, 403)] {
        let resp = http
            .post(format!("{base}/sf/1/put"))
            .header(HEADER_TAG, hex::encode(carrier_keys.tag))
            .header(HEADER_PK, hex::encode(carrier_keys.write_pk))
            .header(HEADER_SIG, hex::encode(s))
            .body(wire.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), expected);
    }

    // Pull.
    let pull_resp = http
        .post(format!("{base}/sf/1/pull"))
        .body(
            serde_json::to_vec(&PullRequest {
                tag: hex::encode(carrier_keys.tag),
                after: 0,
                limit: 16,
            })
            .unwrap(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(pull_resp.status(), 200);
    let _ = pull_resp.bytes().await.unwrap();

    // Watch (immediate ready + short timeout).
    let watch_resp = http
        .post(format!("{base}/sf/1/watch"))
        .body(
            serde_json::to_vec(&WatchRequest {
                tags: vec![WatchTag {
                    tag: hex::encode(carrier_keys.tag),
                    after: 0,
                }],
                timeout_ms: 100,
            })
            .unwrap(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(watch_resp.status(), 200);
    let _ = watch_resp.bytes().await.unwrap();

    // Failed TLS handshake.
    let mut failed = TcpStream::connect((Ipv4Addr::LOCALHOST, https))
        .await
        .unwrap();
    failed.write_all(b"not a TLS handshake\r\n\r\n").await.unwrap();
    let mut ignored = Vec::new();
    let _ = failed.read_to_end(&mut ignored).await;

    // Plane 1 expiry check.
    let store = lmk_membership::store::Store::open(&state).unwrap();
    while store.expire(i64::MAX as u64).unwrap() {}
    drop(store);
    let response = https_raw("127.0.0.1", https, &cert, &post("/membership/6/read", None, &read)).await;
    assert!(matches!(answer::<Page>(&response), Answer::Expired { .. }), "{response}");
    let response = https_raw("127.0.0.1", https, &cert, &post("/membership/6/heads", None, &heads)).await;
    assert!(
        matches!(answer::<Moved>(&response), Answer::Ok(moved) if moved.expired.len() == 1),
        "{response}"
    );
    server.abort();

    let text = String::from_utf8_lossy(&journal.0.lock().unwrap()).into_owned();
    assert!(
        text.contains("the control line"),
        "the control: the journal holds this process's lines:\n{text}"
    );
    let reference = head::reference(&key, &capability);
    let secrets = vec![
        ("the capability", forms(&capability)),
        ("the reference", forms(&reference)),
        ("the key", forms(&key)),
        ("carrier tag", forms(&carrier_keys.tag)),
        ("carrier write_pk", forms(&carrier_keys.write_pk)),
        ("carrier sig", forms(&sig)),
        ("carrier bad_sig", forms(&bad_sig)),
        ("carrier sha256", forms(&wire_sha)),
        ("carrier ciphertext prefix", forms(&wire[..32])),
        ("an address", vec!["127.0.0.1".into()]),
    ];
    for (what, forms) in secrets {
        for form in forms {
            assert!(
                !text.contains(&form),
                "the journal holds {what} as {form}:\n{text}"
            );
        }
    }
}

/// F04 + F45(a): Port 80 enforces per-source & global connection caps and times out stalled 301
/// responses within `HANDSHAKE` (10s).
#[tokio::test(flavor = "multi_thread")]
async fn port_80_enforces_caps_and_times_out_stalled_301() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let (mut config, _) = configure(&state);
    config.max_connections = 3;
    config.max_connections_per_ip = 2;
    let (https, http) = (config.https_port, config.http_port.unwrap());
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    // 1. Per-source cap (2): 2 idle sockets from 127.0.0.1 fill its cap; 3rd from 127.0.0.1 is
    //    dropped immediately without a 301 while ::1 still succeeds.
    let h1 = TcpStream::connect((Ipv4Addr::LOCALHOST, http)).await.unwrap();
    let h2 = TcpStream::connect((Ipv4Addr::LOCALHOST, http)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut blocked = TcpStream::connect((Ipv4Addr::LOCALHOST, http)).await.unwrap();
    let _ = blocked
        .write_all(b"GET /cap HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await;
    let mut blocked_resp = Vec::new();
    let _ = timeout(Duration::from_secs(2), blocked.read_to_end(&mut blocked_resp))
        .await
        .expect("3rd port-80 connection from same IP should close immediately");
    assert!(
        blocked_resp.is_empty(),
        "expected empty drop on per-source cap, got: {}",
        String::from_utf8_lossy(&blocked_resp)
    );

    // Distinct source (::1) takes the 3rd global slot and gets 301.
    let mut v6_ok = TcpStream::connect((std::net::Ipv6Addr::LOCALHOST, http))
        .await
        .unwrap();
    v6_ok
        .write_all(b"GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut v6_resp = String::new();
    v6_ok.read_to_string(&mut v6_resp).await.unwrap();
    assert!(v6_resp.starts_with("HTTP/1.1 301"), "{v6_resp}");

    // 2. Global cap (3): hold 2 from 127.0.0.1 + 1 from ::1 -> 2nd from ::1 is dropped globally.
    let h3 = TcpStream::connect((std::net::Ipv6Addr::LOCALHOST, http))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut global_blocked = TcpStream::connect((std::net::Ipv6Addr::LOCALHOST, http))
        .await
        .unwrap();
    let _ = global_blocked
        .write_all(b"GET /global HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await;
    let mut global_resp = Vec::new();
    let _ = timeout(
        Duration::from_secs(2),
        global_blocked.read_to_end(&mut global_resp),
    )
    .await
    .expect("4th port-80 connection should be dropped by global cap");
    assert!(
        global_resp.is_empty(),
        "expected empty drop on global cap, got: {}",
        String::from_utf8_lossy(&global_resp)
    );

    drop((h1, h2, h3));
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 3. Stalled 301 response drain timeout: send a large URI path with a tiny TCP receive buffer
    //    and stop reading so the 301 response cannot drain; server must time out `serve_connection`
    //    within HANDSHAKE (10s) and close the connection.
    let sock = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    sock.set_recv_buffer_size(4 << 10).unwrap();
    sock.connect(&std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, http)).into())
        .unwrap();
    sock.set_nonblocking(true).unwrap();
    let mut writer = TcpStream::from_std(sock.into()).unwrap();
    let long_path = "a".repeat(300 << 10);
    let req = format!("GET /{long_path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    // Write asynchronously while holding reads stalled until HANDSHAKE + margin elapses.
    let write_res = timeout(Duration::from_secs(14), async {
        // Send request; once the server responds and stalls on our unread buffer, wait past 10s
        // then verify EOF/reset arrives cleanly.
        let _ = writer.write_all(req.as_bytes()).await;
        tokio::time::sleep(Duration::from_secs(11)).await;
        let mut buf = Vec::new();
        let _ = writer.read_to_end(&mut buf).await;
        buf
    })
    .await
    .expect("stalled port-80 301 response was not closed within HANDSHAKE timeout");
    assert!(
        write_res.len() < req.len(),
        "expected server to abort stalled 301 before full {}B drained, got {}B",
        req.len(),
        write_res.len()
    );

    // Port 80 remains healthy after stalled connection closes.
    let after = http_get(
        http,
        "GET /after HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(after.starts_with("HTTP/1.1 301"), "{after}");

    server.abort();
}

/// F50: `serve_with_shutdown` gracefully drains active connections, aborts maintainers, and runs
/// final truncating SQLite WAL checkpoints on both `membership.db` and `carrier.db`.
#[tokio::test(flavor = "multi_thread")]
async fn serve_with_shutdown_drains_connections_and_checkpoints_wals() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let (config, cert) = configure(&state);
    let https = config.https_port;

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve_with_shutdown(config, async move {
        let _ = rx.await;
    }));
    wait_for_https(https).await;

    // Write to both Plane 1 (membership.db) and Plane 2 (carrier.db) over HTTP/2.
    let tls = client_tls_config(&cert, &[b"h2"]);
    let http = reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .no_proxy()
        .build()
        .unwrap();
    let base = format!("https://localhost:{https}");

    let app = http
        .post(format!("{base}/membership/6/append"))
        .body(append_json(9, b"checkpoint-entry"))
        .send()
        .await
        .unwrap();
    assert_eq!(app.status(), 200);
    let _ = app.bytes().await.unwrap();

    let keys = CarrierKeys::from_ikm(&[0x99; 32]);
    let wire = seal_v1(
        &keys.tag,
        &keys.outer_aead_key,
        &keys.nonce_key,
        SF_KIND_HELD_INLINE,
        b"checkpoint-carrier-payload",
    )
    .unwrap();
    let sig = sign_put(&keys.write_sk, &keys.tag, &wire);
    let put = http
        .post(format!("{base}/sf/1/put"))
        .header(HEADER_TAG, hex::encode(keys.tag))
        .header(HEADER_PK, hex::encode(keys.write_pk))
        .header(HEADER_SIG, hex::encode(sig))
        .body(wire)
        .send()
        .await
        .unwrap();
    assert_eq!(put.status(), 200);
    let _ = put.bytes().await.unwrap();

    // Keep the pooled H2 client alive while triggering shutdown to exercise GOAWAY graceful drain.
    tx.send(()).unwrap();
    timeout(Duration::from_secs(8), server)
        .await
        .expect("serve_with_shutdown did not exit within bounded drain window")
        .unwrap()
        .unwrap();
    drop(http);

    // Both WAL files must be truncated to 0 bytes (or removed) after final WAL checkpoint.
    for wal in ["membership.db-wal", "carrier.db-wal"] {
        let path = state.join(wal);
        if path.exists() {
            let len = std::fs::metadata(&path).unwrap().len();
            assert_eq!(len, 0, "{wal} was not truncated on shutdown (len={len})");
        }
    }

    // Reopen both stores and verify committed data survived cleanly.
    let m_store = lmk_membership::store::Store::open(&state).unwrap();
    let page = m_store.read(&m_store.log(&[9; 32]), 0).unwrap();
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].0, b"checkpoint-entry");

    let c_store =
        lmk_serve::carrier::store::MailboxStore::open(Some(state.clone()), Default::default())
            .unwrap();
    let c_page = c_store.pull(&keys.tag, 0, 10).unwrap();
    assert_eq!(c_page.items.len(), 1);
}

/// A-H1: Stalled header-only Plane 1 requests claiming `Content-Length: 2097152` reserve only a
/// small initial allowance (not `2 * Content-Length + 4 MiB`), abort at the upload-rate grace with
/// `408`, debit the source's `reads` quota, and never starve concurrent `/heads` from another IP.
#[tokio::test(flavor = "multi_thread")]
async fn stalled_plane1_read_bodies_do_not_exhaust_global_budget_and_charge_quota() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let (mut config, cert) = configure(&state);
    config.membership = Some(lmk_membership::service::Policy {
        bytes_at_once: 2 << 20,
        bytes_at_once_in_all: 4 << 20,
        requests_at_once: 8,
        reads_per_minute: 3,
        ..lmk_membership::service::Policy::default()
    });
    let https = config.https_port;
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    // Open 4 stalled header-only POST /membership/6/read requests claiming 2 MiB each from 127.0.0.1.
    // Under the old bug, even 1 request reserved 8 MiB and failed or pinned the 4 MiB global cap.
    let mut stalled = Vec::new();
    for _ in 0..4 {
        let mut tls = tls_connect("127.0.0.1", https, &cert).await;
        tls.write_all(
            b"POST /membership/6/read HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2097152\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        stalled.push(tls);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    // While all 4 stalled reads are held open, a concurrent `/heads` from `::1` succeeds (`200`).
    let heads_body = serde_json::to_vec(&Heads { logs: vec![] }).unwrap();
    let heads_resp = https_raw(
        "::1",
        https,
        &cert,
        &post("/membership/6/heads", None, &heads_body),
    )
    .await;
    assert!(
        heads_resp.starts_with("HTTP/1.1 200"),
        "stalled Plane 1 reads starved another IP: {heads_resp}"
    );
    assert!(matches!(answer::<Moved>(&heads_resp), Answer::Ok(_)));

    // All 4 stalled requests must time out with 408 well before 15s (5s grace).
    for mut tls in stalled {
        let mut buf = Vec::new();
        let _ = timeout(Duration::from_secs(9), tls.read_to_end(&mut buf))
            .await
            .expect("stalled Plane 1 body did not time out within 9s");
        let resp = String::from_utf8_lossy(&buf);
        assert!(
            resp.starts_with("HTTP/1.1 408"),
            "expected 408 on stalled Plane 1 body, got: {resp}"
        );
    }

    // The 4 aborted reads debited `127.0.0.1`'s `reads` quota (3/min), so the next read is
    // rejected up front with HTTP 429 before reading its body (A-H1 / L1).
    let read_body = serde_json::to_vec(&Read {
        capability: [5; 32],
        after: 0,
    })
    .unwrap();
    let read_resp = https_raw(
        "127.0.0.1",
        https,
        &cert,
        &post("/membership/6/read", None, &read_body),
    )
    .await;
    assert!(
        read_resp.starts_with("HTTP/1.1 429"),
        "exhausted Plane 1 quota must be rejected up front with 429 before body read: {read_resp}"
    );

    server.abort();
}

/// L2: A small `Route::Append` whose signed `Head` answer is larger than the request body keeps a
/// 4 KiB floor on admission so it never fails with `503` after committing to SQLite.
#[tokio::test(flavor = "multi_thread")]
async fn append_never_returns_503_after_commit_when_answer_exceeds_small_body() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let (mut config, cert) = configure(&state);
    // Tight global cap equal to exactly one 4 KiB Append floor.
    config.membership = Some(lmk_membership::service::Policy {
        bytes_at_once: 4 << 10,
        bytes_at_once_in_all: 4 << 10,
        ..lmk_membership::service::Policy::default()
    });
    let https = config.https_port;
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    let append_body = serde_json::to_vec(&Append {
        capability: [77; 32],
        entries: vec![Bytes(vec![1])],
    })
    .unwrap();
    let resp = https_raw(
        "127.0.0.1",
        https,
        &cert,
        &post("/membership/6/append", None, &append_body),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"), "small Append must succeed: {resp}");
    assert!(matches!(answer::<Appended>(&resp), Answer::Ok(_)));

    server.abort();
}

/// X-M1: Plane 1 `Read` requests do not reserve `4 MiB` up front while queued for `db_work`,
/// so concurrent small reads exceeding `bytes_at_once_in_all / 4 MiB` all succeed (`200`).
#[tokio::test(flavor = "multi_thread")]
async fn concurrent_plane1_reads_succeed_under_tight_global_byte_cap() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let (mut config, cert) = configure(&state);
    let store = lmk_membership::store::Store::open(&state).unwrap();
    store
        .append(&store.log(&[42; 32]), &[Bytes(b"hello-xm1".to_vec())])
        .unwrap();
    drop(store);

    config.membership = Some(lmk_membership::service::Policy {
        db_work: 1,
        // 1 MiB global cap (< 1 old 4 MiB Read reservation!) and 8 concurrent requests.
        bytes_at_once: 1 << 20,
        bytes_at_once_in_all: 1 << 20,
        requests_at_once: 8,
        ..lmk_membership::service::Policy::default()
    });
    let https = config.https_port;
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    let tls = client_tls_config(&cert, &[b"h2"]);
    let http = reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .no_proxy()
        .build()
        .unwrap();
    let url = format!("https://localhost:{https}/membership/6/read");
    let body = serde_json::to_vec(&Read {
        capability: [42; 32],
        after: 0,
    })
    .unwrap();

    let mut tasks = Vec::new();
    for _ in 0..6 {
        let http = http.clone();
        let url = url.clone();
        let body = body.clone();
        tasks.push(tokio::spawn(async move {
            let resp = http.post(&url).body(body).send().await.unwrap();
            assert_eq!(resp.status(), 200);
            let bytes = resp.bytes().await.unwrap();
            let parsed: Answer<Page> = serde_json::from_slice(&bytes).unwrap();
            assert!(matches!(parsed, Answer::Ok(page) if page.entries.len() == 1));
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }

    server.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_prefers_x25519mlkem768_and_falls_back_to_x25519() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let (config, cert_der) = configure(&state);
    let cert_pem = std::fs::read(state.join("cert.pem")).unwrap();
    let https = config.https_port;
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(serve_with_shutdown(config, async move {
        let _ = shutdown_rx.await;
    }));
    wait_for_https(https).await;

    // 1. Production client (`lmk_carrier::build_tls_config`) <-> production server: must negotiate
    //    TLS 1.3, h2 ALPN, and hybrid post-quantum `X25519MLKEM768`, and exchange application data.
    let prod_tls = lmk_carrier::build_tls_config(Some(&cert_pem)).unwrap();
    let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, https)).await.unwrap();
    let pq_stream = tokio_rustls::TlsConnector::from(Arc::new(prod_tls.clone()))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(pq_stream.get_ref().1.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
    assert_eq!(pq_stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    assert_eq!(
        pq_stream.get_ref().1.negotiated_key_exchange_group().map(|g| g.name()),
        Some(rustls::NamedGroup::X25519MLKEM768),
    );
    drop(pq_stream);

    // Confirm HTTP/1.1 app data over the same production provider too.
    let mut prod_h1 = prod_tls;
    prod_h1.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, https)).await.unwrap();
    let mut pq_h1 = tokio_rustls::TlsConnector::from(Arc::new(prod_h1))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(pq_h1.get_ref().1.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
    assert_eq!(pq_h1.get_ref().1.alpn_protocol(), Some(b"http/1.1".as_slice()));
    assert_eq!(
        pq_h1.get_ref().1.negotiated_key_exchange_group().map(|g| g.name()),
        Some(rustls::NamedGroup::X25519MLKEM768),
    );
    pq_h1
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut body = String::new();
    pq_h1.read_to_string(&mut body).await.unwrap();
    assert!(body.starts_with("HTTP/1.1 200"), "{body}");

    // 2. Classical X25519-only ring client <-> production server: must fall back cleanly to X25519.
    let mut ring_x25519 = rustls::crypto::ring::default_provider();
    ring_x25519.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let mut classical_client = rustls::ClientConfig::builder_with_provider(Arc::new(ring_x25519.clone()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    classical_client.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, https)).await.unwrap();
    let mut classical_stream = tokio_rustls::TlsConnector::from(Arc::new(classical_client))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(
        classical_stream.get_ref().1.negotiated_key_exchange_group().map(|g| g.name()),
        Some(rustls::NamedGroup::X25519),
    );
    classical_stream
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut body2 = String::new();
    classical_stream.read_to_string(&mut body2).await.unwrap();
    assert!(body2.starts_with("HTTP/1.1 200"), "{body2}");

    let _ = shutdown_tx.send(());
    server.await.unwrap().unwrap();

    // 3. Production client <-> classical X25519-only ring server: must fall back cleanly to X25519.
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let srv_cert_pem = ck.cert.pem();
    let srv_key = rustls::pki_types::PrivateKeyDer::Pkcs8(ck.signing_key.serialize_der().into());
    let mut srv_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(ring_x25519))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![ck.cert.der().clone()], srv_key)
        .unwrap();
    srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let peer = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut req = [0u8; 4];
        tls.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"ping");
        tls.write_all(b"pong").await.unwrap();
        tls.shutdown().await.unwrap();
    });

    let prod_to_classical = lmk_carrier::build_tls_config(Some(srv_cert_pem.as_bytes())).unwrap();
    let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.unwrap();
    let mut stream = tokio_rustls::TlsConnector::from(Arc::new(prod_to_classical))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(
        stream.get_ref().1.negotiated_key_exchange_group().map(|g| g.name()),
        Some(rustls::NamedGroup::X25519),
    );
    stream.write_all(b"ping").await.unwrap();
    let mut pong = [0u8; 4];
    stream.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"pong");
    peer.await.unwrap();
}
