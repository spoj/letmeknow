use std::{
    net::{Ipv4Addr, TcpListener},
    path::Path,
    sync::Arc,
    time::Duration,
};

use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::{TokioExecutor, TokioIo};
use lmk_proto::{
    Bytes as ProtoBytes,
    membership::{Answer, Append, Appended, Page, Read},
    sf::{
        CarrierKeys, HEADER_FULL, HEADER_PK, HEADER_SIG, HEADER_TAG, PullRequest, SF_BUCKETS,
        SF_KIND_HELD_INLINE, WatchRequest, WatchTag, decode_pull_response, seal_v1, sign_put,
    },
};
use lmk_serve::{
    CarrierPolicy, Certificate, IpConnLimiter, ServeConfig,
    carrier::store::{MailboxStore, PullEncoded, StoreConfig},
    serve,
};
use rustls::pki_types::{CertificateDer, ServerName};
use sha2::Digest;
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

fn client_tls_h2(cert: &CertificateDer<'static>) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    tls
}

fn h2_reqwest(cert: &CertificateDer<'static>) -> reqwest::Client {
    reqwest::Client::builder()
        .tls_backend_preconfigured(client_tls_h2(cert))
        .no_proxy()
        .build()
        .unwrap()
}

fn configure_with(
    state: &Path,
    carrier: CarrierPolicy,
) -> (ServeConfig, CertificateDer<'static>) {
    lmk_membership::store::Store::initialize(state).unwrap();
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(state.join("cert.pem"), ck.cert.pem()).unwrap();
    std::fs::write(state.join("key.pem"), ck.signing_key.serialize_pem()).unwrap();

    let mut config = ServeConfig::new("localhost", state);
    config.https_port = free_port();
    config.http_port = None;
    config.certificate = Certificate::Files {
        chain: state.join("cert.pem"),
        key: state.join("key.pem"),
    };
    config.carrier = Some(carrier);
    (config, ck.cert.der().clone())
}

async fn wait_for_https(port: u16) {
    for _ in 0..50 {
        if TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// C5: Under HTTP/2 multiplexing on a single TCP/TLS connection, a stalled `/sf/1/pull` resets
/// ONLY its own stream (`RST_STREAM`) while sibling `/membership/6/append` streams on the same
/// connection succeed cleanly both during and after the reset.
#[tokio::test(flavor = "multi_thread")]
async fn h2_stalled_pull_resets_only_its_stream_while_membership_append_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let carrier = CarrierPolicy {
        pull_chunk_stall: Duration::from_secs(2),
        pull_resp_timeout: Duration::from_secs(5),
        // Tighter than 2 x 4 MiB so Stream 4's fresh 4 MiB pull can ONLY succeed if Stream 1's
        // exact 4 MiB response Admission was released immediately on RST_STREAM.
        bytes_at_once: 6 << 20,
        ..CarrierPolicy::default()
    };
    let (config, cert) = configure_with(&state, carrier);
    let https = config.https_port;
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    // Seed a 4 MiB blob so `/sf/1/pull` far exceeds the client's 64 KiB stream flow-control window.
    let keys = CarrierKeys::from_ikm(&[0xc5; 32]);
    let big_payload = vec![0x42u8; (3 << 20) + 123];
    let big_wire = seal_v1(
        &keys.tag,
        &keys.outer_aead_key,
        &keys.nonce_key,
        SF_KIND_HELD_INLINE,
        &big_payload,
    )
    .unwrap();
    assert_eq!(big_wire.len(), SF_BUCKETS[5]); // 4 MiB
    let sig = sign_put(&keys.write_sk, &keys.tag, &big_wire);

    let setup_client = h2_reqwest(&cert);
    let put_resp = setup_client
        .post(format!("https://localhost:{https}/sf/1/put"))
        .header(HEADER_TAG, hex::encode(keys.tag))
        .header(HEADER_PK, hex::encode(keys.write_pk))
        .header(HEADER_SIG, hex::encode(sig))
        .body(big_wire)
        .send()
        .await
        .unwrap();
    assert_eq!(put_resp.status(), 200);

    // Open ONE raw HTTP/2 connection with a fixed 64 KiB stream window so the server blocks on
    // flow-control capacity for Stream 1 while the connection window (2 MiB) stays wide open.
    let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, https))
        .await
        .unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_tls_h2(&cert)));
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));

    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .adaptive_window(false)
        .initial_stream_window_size(64 << 10)
        .initial_connection_window_size(2 << 20)
        .handshake::<_, Full<Bytes>>(TokioIo::new(tls))
        .await
        .unwrap();
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    // Stream 1: POST /sf/1/pull — read headers (`200`), then intentionally DO NOT read its body!
    let pull_req_bytes = serde_json::to_vec(&PullRequest {
        tag: hex::encode(keys.tag),
        after: 0,
        limit: 16,
    })
    .unwrap();
    let pull_req = Request::builder()
        .method(Method::POST)
        .uri("/sf/1/pull")
        .header("host", "localhost")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(pull_req_bytes)))
        .unwrap();
    let mut stalled_pull = sender.send_request(pull_req).await.unwrap();
    assert_eq!(stalled_pull.status(), 200);

    // Helper to send `/membership/6/append` on the EXACT SAME H2 connection.
    let send_append = |sender: &mut hyper::client::conn::http2::SendRequest<Full<Bytes>>,
                       cap: u8,
                       msg: &'static [u8]| {
        let body = serde_json::to_vec(&Append {
            capability: [cap; 32],
            entries: vec![ProtoBytes(msg.to_vec())],
        })
        .unwrap();
        let req = Request::builder()
            .method(Method::POST)
            .uri("/membership/6/append")
            .header("host", "localhost")
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        sender.send_request(req)
    };

    // Stream 2 (DURING stall): membership append succeeds immediately on the same H2 connection.
    let resp_during = send_append(&mut sender, 11, b"during-stall").await.unwrap();
    assert_eq!(resp_during.status(), 200);
    let body_during = resp_during.into_body().collect().await.unwrap().to_bytes();
    assert!(matches!(
        serde_json::from_slice::<Answer<Appended>>(&body_during).unwrap(),
        Answer::Ok(_)
    ));

    // Wait past `pull_chunk_stall` (2s) so the server resets ONLY Stream 1.
    tokio::time::sleep(Duration::from_millis(2_600)).await;

    // Drain Stream 1 — it MUST fail with an H2 stream error (RST_STREAM), not return the full 4 MiB!
    let pull_drain = timeout(Duration::from_secs(5), stalled_pull.body_mut().collect())
        .await
        .expect("stalled stream was not reset");
    assert!(
        pull_drain.is_err(),
        "stalled /sf/1/pull stream should have been reset via RST_STREAM"
    );

    // Stream 3 (AFTER Stream 1 reset): the SAME H2 connection is still alive and serves membership!
    let resp_after = send_append(&mut sender, 11, b"after-reset").await.unwrap();
    assert_eq!(resp_after.status(), 200);
    let body_after = resp_after.into_body().collect().await.unwrap().to_bytes();
    let Answer::Ok(appended) = serde_json::from_slice::<Answer<Appended>>(&body_after).unwrap()
    else {
        panic!("expected Ok(Appended)");
    };
    assert_eq!(appended.head.length, 2);

    // Stream 4: a fresh `/sf/1/pull` succeeds cleanly, confirming Stream 1's Admission was released!
    let pull_req2 = Request::builder()
        .method(Method::POST)
        .uri("/sf/1/pull")
        .header("host", "localhost")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(
            serde_json::to_vec(&PullRequest {
                tag: hex::encode(keys.tag),
                after: 0,
                limit: 16,
            })
            .unwrap(),
        )))
        .unwrap();
    let fresh_pull = sender.send_request(pull_req2).await.unwrap();
    assert_eq!(fresh_pull.status(), 200);
    let fresh_bytes = fresh_pull.into_body().collect().await.unwrap().to_bytes();
    assert!(fresh_bytes.len() > (4 << 20));

    drop(sender);
    conn_task.abort();
    server.abort();
}

/// Disk exhaustion isolation: flooding `/sf/1/put` under a breached hard free-space floor returns
/// `507 Insufficient Storage` on Plane 2 while concurrent `/membership/6/{append,read}` requests
/// experience ZERO `503`/`ENOSPC` failures.
#[tokio::test(flavor = "multi_thread")]
async fn carrier_disk_exhaustion_never_impacts_membership_plane() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");

    // Simulate a 10 GiB partition with only 400 MiB free (< 512 MiB hard floor):
    // startup passes cleanly (`disk 4 MiB <= 10 GiB - 512 MiB`), while every PUT hits `507`.
    let carrier = CarrierPolicy {
        disk: 4 << 20,
        min_free: Some(1 << 30),
        space_probe: Some(Arc::new(|| Ok((400 << 20, 10 << 30)))),
        ..CarrierPolicy::default()
    };
    let (config, cert) = configure_with(&state, carrier);
    let https = config.https_port;
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    let client = reqwest::Client::builder()
        .tls_backend_preconfigured(client_tls_h2(&cert))
        .no_proxy()
        .resolve("localhost", (Ipv4Addr::LOCALHOST, https).into())
        .build()
        .unwrap();
    let base = format!("https://localhost:{https}");
    let keys = CarrierKeys::from_ikm(&[0x57; 32]);

    let flood = tokio::spawn({
        let client = client.clone();
        let base = base.clone();
        let keys = keys.clone();
        async move {
            let mut got_507 = 0usize;
            for i in 0u8..16 {
                let wire = seal_v1(
                    &keys.tag,
                    &keys.outer_aead_key,
                    &keys.nonce_key,
                    SF_KIND_HELD_INLINE,
                    &[i; 64],
                )
                .unwrap();
                let sig = sign_put(&keys.write_sk, &keys.tag, &wire);
                let resp = client
                    .post(format!("{base}/sf/1/put"))
                    .header(HEADER_TAG, hex::encode(keys.tag))
                    .header(HEADER_PK, hex::encode(keys.write_pk))
                    .header(HEADER_SIG, hex::encode(sig))
                    .body(wire)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), 507);
                let body = resp.text().await.unwrap();
                assert!(body.contains("storage_full"), "{body}");
                got_507 += 1;
            }
            got_507
        }
    });

    // Concurrently hammer Plane 1 append + read.
    for i in 0u8..16 {
        let app_resp = client
            .post(format!("{base}/membership/6/append"))
            .body(
                serde_json::to_vec(&Append {
                    capability: [0x21; 32],
                    entries: vec![ProtoBytes(vec![i; 64])],
                })
                .unwrap(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(app_resp.status(), 200);
        let ans: Answer<Appended> =
            serde_json::from_slice(&app_resp.bytes().await.unwrap()).unwrap();
        assert!(matches!(ans, Answer::Ok(_)));
    }
    let read_resp = client
        .post(format!("{base}/membership/6/read"))
        .body(
            serde_json::to_vec(&Read {
                capability: [0x21; 32],
                after: 0,
            })
            .unwrap(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(read_resp.status(), 200);
    let Answer::Ok(page) =
        serde_json::from_slice::<Answer<Page>>(&read_resp.bytes().await.unwrap()).unwrap()
    else {
        panic!("expected Ok(Page)");
    };
    assert_eq!(page.entries.len(), 16);
    assert_eq!(flood.await.unwrap(), 16);

    server.abort();
}

/// C6: PUT quotas are charged BEFORE SHA-256/Ed25519 verification and INCLUDING dedup hits.
#[tokio::test(flavor = "multi_thread")]
async fn put_quotas_charge_before_verify_and_on_dedup_hits() {
    // Part A: bad-signature flood hits 429 before burning CPU.
    let dir1 = tempfile::tempdir().unwrap();
    let state1 = dir1.path().join("state");
    let (config1, cert1) = configure_with(
        &state1,
        CarrierPolicy {
            puts_per_minute: 3,
            ..CarrierPolicy::default()
        },
    );
    let https1 = config1.https_port;
    let server1 = tokio::spawn(serve(config1));
    wait_for_https(https1).await;

    let client1 = h2_reqwest(&cert1);
    let base1 = format!("https://localhost:{https1}");
    let keys = CarrierKeys::from_ikm(&[0x61; 32]);
    let wire = seal_v1(
        &keys.tag,
        &keys.outer_aead_key,
        &keys.nonce_key,
        SF_KIND_HELD_INLINE,
        b"quota-test",
    )
    .unwrap();
    let good_sig = sign_put(&keys.write_sk, &keys.tag, &wire);
    let mut bad_sig = good_sig;
    bad_sig[0] ^= 0xff;

    for _ in 0..3 {
        let resp = client1
            .post(format!("{base1}/sf/1/put"))
            .header(HEADER_TAG, hex::encode(keys.tag))
            .header(HEADER_PK, hex::encode(keys.write_pk))
            .header(HEADER_SIG, hex::encode(bad_sig))
            .body(wire.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403);
    }
    let throttled = client1
        .post(format!("{base1}/sf/1/put"))
        .header(HEADER_TAG, hex::encode(keys.tag))
        .header(HEADER_PK, hex::encode(keys.write_pk))
        .header(HEADER_SIG, hex::encode(bad_sig))
        .body(wire.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(throttled.status(), 429);
    assert!(throttled.headers().contains_key("retry-after"));
    server1.abort();

    // Part B: dedup hits still consume PUT quota and hit 429.
    let dir2 = tempfile::tempdir().unwrap();
    let state2 = dir2.path().join("state");
    let (config2, cert2) = configure_with(
        &state2,
        CarrierPolicy {
            puts_per_minute: 3,
            ..CarrierPolicy::default()
        },
    );
    let https2 = config2.https_port;
    let server2 = tokio::spawn(serve(config2));
    wait_for_https(https2).await;

    let client2 = h2_reqwest(&cert2);
    let base2 = format!("https://localhost:{https2}");
    for _ in 0..3 {
        let resp = client2
            .post(format!("{base2}/sf/1/put"))
            .header(HEADER_TAG, hex::encode(keys.tag))
            .header(HEADER_PK, hex::encode(keys.write_pk))
            .header(HEADER_SIG, hex::encode(good_sig))
            .body(wire.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    }
    let dedup_throttled = client2
        .post(format!("{base2}/sf/1/put"))
        .header(HEADER_TAG, hex::encode(keys.tag))
        .header(HEADER_PK, hex::encode(keys.write_pk))
        .header(HEADER_SIG, hex::encode(good_sig))
        .body(wire)
        .send()
        .await
        .unwrap();
    assert_eq!(dedup_throttled.status(), 429);
    assert!(dedup_throttled.headers().contains_key("retry-after"));
    server2.abort();
}

/// Watch concurrency limits distinguish per-source (429) vs global (503) caps.
#[tokio::test(flavor = "multi_thread")]
async fn watch_concurrency_enforces_per_source_429_and_global_503() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let (config, cert) = configure_with(
        &state,
        CarrierPolicy {
            watches_per_source: 2,
            watches_total: 3,
            ..CarrierPolicy::default()
        },
    );
    let https = config.https_port;
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    let tag_hex = hex::encode([0x19u8; 32]);
    let watch_body = WatchRequest {
        tags: vec![WatchTag {
            tag: tag_hex,
            after: 0,
        }],
        timeout_ms: 5_000,
    };

    // Build two clients pinned to IPv4 (127.0.0.1) and IPv6 (::1) so they have distinct Sources.
    let v4_client = reqwest::Client::builder()
        .tls_backend_preconfigured(client_tls_h2(&cert))
        .no_proxy()
        .resolve("localhost", (Ipv4Addr::LOCALHOST, https).into())
        .build()
        .unwrap();
    let v6_client = reqwest::Client::builder()
        .tls_backend_preconfigured(client_tls_h2(&cert))
        .no_proxy()
        .resolve("localhost", (std::net::Ipv6Addr::LOCALHOST, https).into())
        .build()
        .unwrap();
    let url = format!("https://localhost:{https}/sf/1/watch");

    let watch_bytes = serde_json::to_vec(&watch_body).unwrap();

    // Hold 2 watches from 127.0.0.1.
    let mut held = Vec::new();
    for _ in 0..2 {
        let c = v4_client.clone();
        let u = url.clone();
        let b = watch_bytes.clone();
        held.push(tokio::spawn(async move {
            c.post(u).body(b).send().await.unwrap().status()
        }));
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 3rd watch from 127.0.0.1 hits per-source limit -> 429.
    let src_limited = v4_client
        .post(&url)
        .body(watch_bytes.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(src_limited.status(), 429);

    // 1st watch from ::1 takes the 3rd global slot.
    held.push(tokio::spawn({
        let c = v6_client.clone();
        let u = url.clone();
        let b = watch_bytes.clone();
        async move { c.post(u).body(b).send().await.unwrap().status() }
    }));
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 2nd watch from ::1 hits global `watches_total = 3` limit -> 503.
    let global_limited = v6_client
        .post(&url)
        .body(watch_bytes)
        .send()
        .await
        .unwrap();
    assert_eq!(global_limited.status(), 503);

    for h in held {
        h.abort();
    }
    server.abort();
}

/// Rapid `timeout_ms: 0` `/sf/1/watch` polls are rate-limited (`429`) before touching `read_work`.
#[tokio::test(flavor = "multi_thread")]
async fn rapid_zero_timeout_watch_flood_hits_429() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let (config, cert) = configure_with(
        &state,
        CarrierPolicy {
            watches_per_minute: 3,
            ..CarrierPolicy::default()
        },
    );
    let https = config.https_port;
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    let client = h2_reqwest(&cert);
    let url = format!("https://localhost:{https}/sf/1/watch");
    let watch_bytes = serde_json::to_vec(&WatchRequest {
        tags: vec![WatchTag {
            tag: hex::encode([0x44u8; 32]),
            after: 0,
        }],
        timeout_ms: 0,
    })
    .unwrap();

    for _ in 0..3 {
        let resp = client
            .post(&url)
            .body(watch_bytes.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    }
    let throttled = client.post(&url).body(watch_bytes).send().await.unwrap();
    assert_eq!(throttled.status(), 429);
    assert!(throttled.headers().contains_key("retry-after"));

    server.abort();
}

/// Opus #6: PUT without Content-Length returns 411; per-IP connection cap blocks excess TCP
/// connections before TLS; idle H2 connections close cleanly after `h2_idle_timeout`.
#[tokio::test(flavor = "multi_thread")]
async fn put_requires_content_length_and_connection_caps_and_h2_idle_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let (mut config, cert) = configure_with(&state, CarrierPolicy::default());
    config.max_connections_per_ip = 2;
    config.h2_idle_timeout = Duration::from_millis(600);
    let https = config.https_port;
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    let keys = CarrierKeys::from_ikm(&[0x77; 32]);
    let wire = seal_v1(
        &keys.tag,
        &keys.outer_aead_key,
        &keys.nonce_key,
        SF_KIND_HELD_INLINE,
        b"chunked-put",
    )
    .unwrap();
    let sig = sign_put(&keys.write_sk, &keys.tag, &wire);

    // 1. Chunked PUT without Content-Length returns 411 Length Required.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let mut h1_tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    h1_tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let h1_connector = tokio_rustls::TlsConnector::from(Arc::new(h1_tls));

    let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, https)).await.unwrap();
    let mut tls = h1_connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let chunked_req = format!(
        "POST /sf/1/put HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n{HEADER_TAG}: {}\r\n{HEADER_PK}: {}\r\n{HEADER_SIG}: {}\r\nConnection: close\r\n\r\n0\r\n\r\n",
        hex::encode(keys.tag),
        hex::encode(keys.write_pk),
        hex::encode(sig),
    );
    tls.write_all(chunked_req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    let _ = tls.read_to_end(&mut resp).await;
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(resp_str.starts_with("HTTP/1.1 411"), "{resp_str}");
    drop(tls);
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 2. Per-IP connection cap (2): 2 open connections from 127.0.0.1 succeed, 3rd is dropped
    // before TLS completes, while ::1 still gets 200 /ping.
    let mut held_conns = Vec::new();
    for _ in 0..2 {
        let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, https)).await.unwrap();
        let tls = h1_connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        held_conns.push(tls);
    }
    let tcp3 = TcpStream::connect((Ipv4Addr::LOCALHOST, https)).await.unwrap();
    assert!(
        h1_connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp3)
            .await
            .is_err(),
        "3rd connection from same IP should be refused by per-IP cap"
    );

    let v6_tcp = TcpStream::connect((std::net::Ipv6Addr::LOCALHOST, https))
        .await
        .unwrap();
    let mut v6_tls = h1_connector
        .connect(ServerName::try_from("localhost").unwrap(), v6_tcp)
        .await
        .unwrap();
    v6_tls
        .write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut v6_resp = Vec::new();
    let _ = v6_tls.read_to_end(&mut v6_resp).await;
    assert!(
        String::from_utf8_lossy(&v6_resp).starts_with("HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&v6_resp)
    );
    drop(held_conns);
    drop(v6_tls);
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 3. H2 idle connection timeout (600 ms): after 1 request + 0 active streams, connection closes.
    let h2_connector = tokio_rustls::TlsConnector::from(Arc::new(client_tls_h2(&cert)));
    let h2_tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, https)).await.unwrap();
    let h2_tls = h2_connector
        .connect(ServerName::try_from("localhost").unwrap(), h2_tcp)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake::<_, Full<Bytes>>(TokioIo::new(h2_tls))
        .await
        .unwrap();
    let conn_task = tokio::spawn(conn);

    let ping_req = Request::builder()
        .method(Method::GET)
        .uri("/ping")
        .header("host", "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let ping_resp = sender.send_request(ping_req).await.unwrap();
    assert_eq!(ping_resp.status(), 200);
    let _ = ping_resp.into_body().collect().await.unwrap();

    // Idle connection must close cleanly well within 3 seconds (configured 600 ms timeout).
    assert!(
        timeout(Duration::from_secs(3), conn_task).await.is_ok(),
        "idle H2 connection was not closed after h2_idle_timeout"
    );

    server.abort();
}

/// F05 + F45(b): An H2 client advertising `SETTINGS_INITIAL_WINDOW_SIZE = 0` on `GET /health` or
/// `GET /does-not-exist` (404) must have its stream timed out and reset, re-arming and firing
/// `H2_IDLE_TIMEOUT` instead of pinning the connection indefinitely.
#[tokio::test(flavor = "multi_thread")]
async fn h2_zero_window_full_body_health_and_404_timeout_and_fire_idle_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let (mut config, cert) = configure_with(&state, CarrierPolicy::default());
    config.h2_idle_timeout = Duration::from_millis(400);
    let https = config.https_port;
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    let probe = |path: &'static str, expected_status: u16| {
        let cert = cert.clone();
        async move {
            let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, https))
                .await
                .unwrap();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(client_tls_h2(&cert)));
            let tls = connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .adaptive_window(false)
                .initial_stream_window_size(0)
                .handshake::<_, Full<Bytes>>(TokioIo::new(tls))
                .await
                .unwrap();
            let conn_task = tokio::spawn(conn);

            let req = Request::builder()
                .method(Method::GET)
                .uri(path)
                .header("host", "localhost")
                .body(Full::new(Bytes::new()))
                .unwrap();
            let mut resp = sender.send_request(req).await.unwrap();
            assert_eq!(resp.status().as_u16(), expected_status, "{path}");

            // Do not read the body until the server's 15s small-drain timeout fires RST_STREAM
            // and H2_IDLE_TIMEOUT (400 ms) closes the connection.
            let conn_res = timeout(Duration::from_secs(20), conn_task).await;
            assert!(
                conn_res.is_ok(),
                "{path}: H2 connection pinned past small-drain + h2_idle_timeout"
            );
            let body_res = timeout(Duration::from_secs(2), resp.body_mut().collect())
                .await
                .expect("stream did not terminate after connection close");
            assert!(
                body_res.is_err(),
                "{path}: zero-window stream should have failed with stream/connection reset"
            );
            drop(sender);
        }
    };

    tokio::join!(probe("/health", 200), probe("/does-not-exist", 404));
    server.abort();
}

/// F06 + F45(c): Two IPv6 `/128` addresses inside the same `/64` share a single per-source
/// connection cap, distinct `/64`s in the same `/48` share `16x` the per-source cap, and
/// IPv4-mapped IPv6 addresses share their IPv4 cap.
#[test]
fn ipv6_same_64_shares_connection_cap_and_48_scales_16x() {
    let limiter = IpConnLimiter::new(2, 256);

    // Two distinct /128s in the same /64 share one cap of 2.
    let g1 = limiter
        .try_acquire("2001:db8:1:2::1".parse().unwrap())
        .expect("1st /128 in /64");
    let g2 = limiter
        .try_acquire("2001:db8:1:2::2".parse().unwrap())
        .expect("2nd /128 in same /64");
    assert!(
        limiter
            .try_acquire("2001:db8:1:2::3".parse().unwrap())
            .is_none(),
        "3rd /128 in same /64 must be refused"
    );

    // Remaining 15 /64s in the same /48 can each hold 2 connections (32 total = 16x).
    let mut wide = Vec::new();
    for subnet in 3u16..18 {
        for host in 1u16..=2 {
            let ip: std::net::IpAddr = format!("2001:db8:1:{subnet:x}::{host}").parse().unwrap();
            wide.push(limiter.try_acquire(ip).expect("within /48 16x cap"));
        }
    }
    assert_eq!(2 + wide.len(), 32);
    // 17th /64 in the same /48 hits the /48 cap (32).
    assert!(
        limiter
            .try_acquire("2001:db8:1:ff::1".parse().unwrap())
            .is_none(),
        "33rd connection in same /48 must be refused"
    );
    // A different /48 is unaffected.
    let other_48 = limiter
        .try_acquire("2001:db8:2:0::1".parse().unwrap())
        .expect("different /48 must succeed");

    // IPv4-mapped IPv6 shares its IPv4 cap.
    let v4_1 = limiter
        .try_acquire("192.0.2.10".parse().unwrap())
        .expect("v4 #1");
    let v4_2 = limiter
        .try_acquire("::ffff:192.0.2.10".parse().unwrap())
        .expect("v4-mapped #2");
    assert!(
        limiter
            .try_acquire("192.0.2.10".parse().unwrap())
            .is_none(),
        "3rd connection across v4 and v4-mapped must be refused"
    );

    drop((g1, g2, wide, other_48, v4_1, v4_2));
    assert_eq!(limiter.tracked_sources(), 0);
}

/// H1: A single IPv6 `/48` is capped at `max_total / 8` (128 on deployed `max_total = 1024`,
/// not `32 * 16 = 512`), while at `max_total = 4096` it still reaches `512 = 32 * 16`.
#[test]
fn ipv6_48_connection_cap_is_bounded_by_one_eighth_of_max_total() {
    let deployed = IpConnLimiter::new(32, 1_024);
    let mut guards = Vec::new();
    for subnet in 0u16..4 {
        for host in 1u16..=32 {
            let ip: std::net::IpAddr = format!("2001:db8:1:{subnet:x}::{host}").parse().unwrap();
            guards.push(deployed.try_acquire(ip).expect("within 1024 / 8 = 128 cap"));
        }
    }
    assert_eq!(guards.len(), 128);
    assert!(
        deployed
            .try_acquire("2001:db8:1:4::1".parse().unwrap())
            .is_none(),
        "129th connection in same /48 must be refused when max_total = 1024"
    );
    let other_48 = deployed
        .try_acquire("2001:db8:2:0::1".parse().unwrap())
        .expect("different /48 must still acquire");
    drop((guards, other_48));
    assert_eq!(deployed.tracked_sources(), 0);

    // At default max_total = 4096, max_total / 8 == 512 == 32 * 16.
    let default_cap = IpConnLimiter::new(32, 4_096);
    let mut wide = Vec::new();
    for subnet in 0u16..16 {
        for host in 1u16..=32 {
            let ip: std::net::IpAddr = format!("2001:db8:a:{subnet:x}::{host}").parse().unwrap();
            wide.push(default_cap.try_acquire(ip).expect("within 512 cap"));
        }
    }
    assert_eq!(wide.len(), 512);
    assert!(
        default_cap
            .try_acquire("2001:db8:a:10::1".parse().unwrap())
            .is_none(),
        "513th connection in same /48 must be refused"
    );
    drop(wide);
    assert_eq!(default_cap.tracked_sources(), 0);
}

/// F29 + F45(d): `/sf/1/pull` encodes in a single buffer, refuses with `503` BEFORE reading large
/// SQLite blobs when `in_flight` headroom is insufficient, and never allows uncharged read
/// amplification.
#[tokio::test(flavor = "multi_thread")]
async fn pull_503_refuses_without_uncharged_sqlite_read_amplification() {
    // Part 1: Direct store check — `pull_encoded` returns `NoHeadroom` when `max_bytes` cannot fit
    // the first blob, and returns wire-identical single-buffer encoding when headroom suffices.
    let keys = CarrierKeys::from_ikm(&[0xd2; 32]);
    let big_wire = seal_v1(
        &keys.tag,
        &keys.outer_aead_key,
        &keys.nonce_key,
        SF_KIND_HELD_INLINE,
        &vec![0x33u8; (3 << 20) + 77],
    )
    .unwrap();
    assert_eq!(big_wire.len(), SF_BUCKETS[5]); // 4 MiB
    let big_sha: [u8; 32] = sha2::Sha256::digest(&big_wire).into();

    let small_keys = CarrierKeys::from_ikm(&[0xd3; 32]);
    let small_wire = seal_v1(
        &small_keys.tag,
        &small_keys.outer_aead_key,
        &small_keys.nonce_key,
        SF_KIND_HELD_INLINE,
        b"small-blob",
    )
    .unwrap();
    let small_sha: [u8; 32] = sha2::Sha256::digest(&small_wire).into();

    {
        let store = MailboxStore::open(None, StoreConfig { ram_only: true, ..Default::default() })
            .unwrap();
        let big_seq = store.put(&keys.tag, &big_sha, &big_wire, 1_000, || true).unwrap().seq;
        let small_seq = store
            .put(&small_keys.tag, &small_sha, &small_wire, 1_000, || true)
            .unwrap()
            .seq;

        assert!(
            matches!(
                store.pull_encoded(&keys.tag, 0, 16, 2 << 20).unwrap(),
                PullEncoded::NoHeadroom
            ),
            "4 MiB item must fail fast with NoHeadroom under 2 MiB budget"
        );
        let PullEncoded::Ready(encoded) = store.pull_encoded(&keys.tag, 0, 16, 5 << 20).unwrap()
        else {
            panic!("expected Ready under 5 MiB budget");
        };
        let (next_seq, has_more, items) = decode_pull_response(&encoded).unwrap();
        assert_eq!((next_seq, has_more, items.len()), (big_seq, false, 1));
        assert_eq!(items[0], (big_seq, big_wire.clone()));

        let PullEncoded::Ready(small_enc) =
            store.pull_encoded(&small_keys.tag, 0, 16, 2 << 20).unwrap()
        else {
            panic!("small item fits under 2 MiB budget");
        };
        let (s_next, s_more, s_items) = decode_pull_response(&small_enc).unwrap();
        assert_eq!((s_next, s_more, s_items.len()), (small_seq, false, 1));
    }

    // Part 2: Live HTTPS server — hold ~4 MiB in flight out of a 6 MiB `bytes_at_once` cap (2 MiB
    // headroom remaining). Repeated pulls for the 4 MiB tag return 503 immediately without
    // consuming `pull_bytes` (because no blob was read), while a 4 KiB tag still pulls 200 OK;
    // once the stall clears, `pull_bytes_per_minute` (9 MiB) caps total delivered bytes cleanly.
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let carrier = CarrierPolicy {
        bytes_at_once: 6 << 20,
        pull_bytes_per_minute: 9 << 20,
        pull_chunk_stall: Duration::from_secs(15),
        pull_resp_timeout: Duration::from_secs(30),
        ..CarrierPolicy::default()
    };
    let (config, cert) = configure_with(&state, carrier);
    let https = config.https_port;
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    let client = reqwest::Client::builder()
        .tls_backend_preconfigured(client_tls_h2(&cert))
        .no_proxy()
        .resolve("localhost", (Ipv4Addr::LOCALHOST, https).into())
        .build()
        .unwrap();
    let base = format!("https://localhost:{https}");

    for (k, w) in [(&keys, &big_wire), (&small_keys, &small_wire)] {
        let sig = sign_put(&k.write_sk, &k.tag, w);
        let resp = client
            .post(format!("{base}/sf/1/put"))
            .header(HEADER_TAG, hex::encode(k.tag))
            .header(HEADER_PK, hex::encode(k.write_pk))
            .header(HEADER_SIG, hex::encode(sig))
            .body(w.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    }

    // Ensure all Part 2 pulls run inside the same fixed 60 s `pull_bytes_per_minute` window so a
    // wall-clock minute boundary between `stalled` and `ok_pull` cannot reset the quota bucket.
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let into_min = now_ms % 60_000;
    if into_min > 50_000 {
        tokio::time::sleep(Duration::from_millis(60_050 - into_min)).await;
    }

    // Stall one 4 MiB pull over a small-window H2 connection to occupy 4 MiB of 6 MiB headroom.
    let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, https))
        .await
        .unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_tls_h2(&cert)));
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .adaptive_window(false)
        .initial_stream_window_size(64 << 10)
        .initial_connection_window_size(2 << 20)
        .handshake::<_, Full<Bytes>>(TokioIo::new(tls))
        .await
        .unwrap();
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let big_pull_body = serde_json::to_vec(&PullRequest {
        tag: hex::encode(keys.tag),
        after: 0,
        limit: 16,
    })
    .unwrap();
    let stalled = sender
        .send_request(
            Request::builder()
                .method(Method::POST)
                .uri("/sf/1/pull")
                .header("host", "localhost")
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(big_pull_body.clone())))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stalled.status(), 200);

    // While 4 MiB is held in flight (2 MiB headroom), 10 pulls for the 4 MiB tag fail fast with
    // 503 (zero 4 MiB SQLite reads) while a 4 KiB pull still succeeds.
    for _ in 0..10 {
        let resp = client
            .post(format!("{base}/sf/1/pull"))
            .body(big_pull_body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 503);
    }
    let small_resp = client
        .post(format!("{base}/sf/1/pull"))
        .body(
            serde_json::to_vec(&PullRequest {
                tag: hex::encode(small_keys.tag),
                after: 0,
                limit: 16,
            })
            .unwrap(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(small_resp.status(), 200);
    let _ = small_resp.bytes().await.unwrap();

    // Release the stalled 4 MiB stream; 2 more 4 MiB pulls exceed the 9 MiB/min `pull_bytes` cap
    // (4 MiB already charged by the stalled stream + 4 MiB + 4 MiB > 9 MiB -> 429).
    drop(stalled);
    drop(sender);
    conn_task.abort();
    tokio::time::sleep(Duration::from_millis(400)).await;

    let ok_pull = client
        .post(format!("{base}/sf/1/pull"))
        .body(big_pull_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(ok_pull.status(), 200);
    let _ = ok_pull.bytes().await.unwrap();

    // Third 4 MiB pull: 8 MiB + ~4 KiB already charged, fits(0) still true so it delivers 4 MiB
    // (total ~12 MiB > 9 MiB), and the next pull is immediately throttled with 429.
    let third_pull = client
        .post(format!("{base}/sf/1/pull"))
        .body(big_pull_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(third_pull.status(), 200);
    let _ = third_pull.bytes().await.unwrap();

    let throttled = client
        .post(format!("{base}/sf/1/pull"))
        .body(big_pull_body)
        .send()
        .await
        .unwrap();
    assert_eq!(throttled.status(), 429);

    server.abort();
}

fn client_tls_h1(cert: &CertificateDer<'static>) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    tls
}

/// M1 (server watch): Stalled `/sf/1/watch` bodies never occupy a `watch_gate` slot, burn watch
/// rate quota up front, and abort with `408` after `SF_WATCH_BODY_TIMEOUT` (2 s).
#[tokio::test(flavor = "multi_thread")]
async fn stalled_watch_body_never_occupies_watch_gate_and_burns_rate_quota() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let (config, cert) = configure_with(
        &state,
        CarrierPolicy {
            watches_per_source: 1,
            watches_total: 1,
            watches_per_minute: 3,
            ..CarrierPolicy::default()
        },
    );
    let https = config.https_port;
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    let h1_connector = tokio_rustls::TlsConnector::from(Arc::new(client_tls_h1(&cert)));

    // Open 2 stalled `/sf/1/watch` requests (headers sent with Content-Length > 0, no body bytes).
    let mut stalled = Vec::new();
    for _ in 0..2 {
        let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, https)).await.unwrap();
        let mut tls = h1_connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        tls.write_all(
            b"POST /sf/1/watch HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 64\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        stalled.push(tls);
    }
    tokio::time::sleep(Duration::from_millis(150)).await;

    // While both stalled watches are in flight, a real watch MUST still get the single
    // `watches_total = 1` / `watches_per_source = 1` slot (200 OK).
    let client = reqwest::Client::builder()
        .tls_backend_preconfigured(client_tls_h2(&cert))
        .no_proxy()
        .resolve("localhost", (Ipv4Addr::LOCALHOST, https).into())
        .build()
        .unwrap();
    let url = format!("https://localhost:{https}/sf/1/watch");
    let watch_bytes = serde_json::to_vec(&WatchRequest {
        tags: vec![WatchTag {
            tag: hex::encode([0x55u8; 32]),
            after: 0,
        }],
        timeout_ms: 0,
    })
    .unwrap();
    let ok_resp = client.post(&url).body(watch_bytes.clone()).send().await.unwrap();
    assert_eq!(
        ok_resp.status(),
        200,
        "stalled watch bodies must not occupy watch_gate slots"
    );

    // Quota was 3/min (2 stalled + 1 valid = 3 spent): the 4th watch MUST hit 429 immediately.
    let throttled = client.post(&url).body(watch_bytes).send().await.unwrap();
    assert_eq!(
        throttled.status(),
        429,
        "stalled watch bodies must burn watch rate quota up front"
    );

    // Both stalled connections must time out with 408 well within 5 s (2 s watch body deadline).
    for mut tls in stalled {
        let mut buf = Vec::new();
        let _ = timeout(Duration::from_secs(5), tls.read_to_end(&mut buf))
            .await
            .expect("stalled watch body did not time out within 5 s");
        let resp = String::from_utf8_lossy(&buf);
        assert!(
            resp.starts_with("HTTP/1.1 408"),
            "expected 408 on stalled watch body, got: {resp}"
        );
    }

    server.abort();
}

/// M1 (server PUT): A slow-trickle `/sf/1/put` body aborts well before 120 s with `408` and still
/// burns PUT quota, while a normal upload succeeds cleanly.
#[tokio::test(flavor = "multi_thread")]
async fn slow_trickle_put_body_aborts_quickly_with_408_and_charges_quota() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let (config, cert) = configure_with(
        &state,
        CarrierPolicy {
            puts_per_minute: 2,
            ..CarrierPolicy::default()
        },
    );
    let https = config.https_port;
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    let keys = CarrierKeys::from_ikm(&[0x91; 32]);
    let wire = seal_v1(
        &keys.tag,
        &keys.outer_aead_key,
        &keys.nonce_key,
        SF_KIND_HELD_INLINE,
        &vec![0xab; 512 << 10],
    )
    .unwrap();
    assert_eq!(wire.len(), SF_BUCKETS[4]); // 1 MiB bucket
    let sig = sign_put(&keys.write_sk, &keys.tag, &wire);

    let h1_connector = tokio_rustls::TlsConnector::from(Arc::new(client_tls_h1(&cert)));
    let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, https)).await.unwrap();
    let tls = h1_connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut reader, mut writer) = tokio::io::split(tls);

    let headers = format!(
        "POST /sf/1/put HTTP/1.1\r\nHost: localhost\r\n{HEADER_TAG}: {}\r\n{HEADER_PK}: {}\r\n{HEADER_SIG}: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        hex::encode(keys.tag),
        hex::encode(keys.write_pk),
        hex::encode(sig),
        wire.len(),
    );
    let started = std::time::Instant::now();
    writer.write_all(headers.as_bytes()).await.unwrap();

    // Trickle 1 byte every 250 ms (4 B/s << 64 KiB/s) while reading for the server's 408 response.
    let trickle = tokio::spawn(async move {
        for _ in 0..40 {
            if writer.write_all(&[0u8]).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    });

    let mut resp_buf = Vec::new();
    let _ = timeout(Duration::from_secs(12), reader.read_to_end(&mut resp_buf))
        .await
        .expect("slow-trickle PUT was not aborted quickly (expected ~5 s, well before 120 s)");
    let elapsed = started.elapsed();
    trickle.abort();

    let resp_str = String::from_utf8_lossy(&resp_buf);
    assert!(
        resp_str.starts_with("HTTP/1.1 408"),
        "expected 408 on slow-trickle PUT, got: {resp_str}"
    );
    assert!(
        elapsed < Duration::from_secs(12),
        "slow-trickle PUT took too long to abort: {elapsed:?}"
    );

    // A normal upload passes cleanly (2nd of 2 puts_per_minute).
    let client = reqwest::Client::builder()
        .tls_backend_preconfigured(client_tls_h2(&cert))
        .no_proxy()
        .resolve("localhost", (Ipv4Addr::LOCALHOST, https).into())
        .build()
        .unwrap();
    let put_url = format!("https://localhost:{https}/sf/1/put");
    let ok_resp = client
        .post(&put_url)
        .header(HEADER_TAG, hex::encode(keys.tag))
        .header(HEADER_PK, hex::encode(keys.write_pk))
        .header(HEADER_SIG, hex::encode(sig))
        .body(wire.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), 200);

    // 3rd PUT hits 429 because the 408 slow-trickle PUT was still charged unconditionally.
    let throttled = client
        .post(&put_url)
        .header(HEADER_TAG, hex::encode(keys.tag))
        .header(HEADER_PK, hex::encode(keys.write_pk))
        .header(HEADER_SIG, hex::encode(sig))
        .body(wire)
        .send()
        .await
        .unwrap();
    assert_eq!(throttled.status(), 429);

    server.abort();
}

/// Opus H2: Over live HTTPS, per-source live-byte cap returns `507` for one source once it hits
/// `max_source_bytes` while idempotent dedup still succeeds (`200`), a distinct source (`::1`)
/// still succeeds (`200`), and `carrier.db` stores only 32-byte keyed source hashes (never raw IPs).
#[tokio::test(flavor = "multi_thread")]
async fn per_source_live_byte_cap_isolates_sources_over_https_and_stores_no_raw_ips() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let (config, cert) = configure_with(
        &state,
        CarrierPolicy {
            disk: 16 << 20,
            min_free: Some(0),
            max_source_bytes: Some(2 << 20),
            ..CarrierPolicy::default()
        },
    );
    let https = config.https_port;
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    let v4_client = reqwest::Client::builder()
        .tls_backend_preconfigured(client_tls_h2(&cert))
        .no_proxy()
        .resolve("localhost", (Ipv4Addr::LOCALHOST, https).into())
        .build()
        .unwrap();
    let v6_client = reqwest::Client::builder()
        .tls_backend_preconfigured(client_tls_h2(&cert))
        .no_proxy()
        .resolve("localhost", (std::net::Ipv6Addr::LOCALHOST, https).into())
        .build()
        .unwrap();
    let put_url = format!("https://localhost:{https}/sf/1/put");

    let make_1mib = |seed: u8| {
        let keys = CarrierKeys::from_ikm(&[seed; 32]);
        let wire = seal_v1(
            &keys.tag,
            &keys.outer_aead_key,
            &keys.nonce_key,
            SF_KIND_HELD_INLINE,
            &vec![seed; 512 << 10],
        )
        .unwrap();
        assert_eq!(wire.len(), SF_BUCKETS[4]); // 1 MiB
        let sig = sign_put(&keys.write_sk, &keys.tag, &wire);
        (keys, wire, sig)
    };

    // 127.0.0.1 uploads 2 x 1 MiB -> both succeed (200 OK).
    let (k1, w1, s1) = make_1mib(0xa1);
    let r1 = v4_client
        .post(&put_url)
        .header(HEADER_TAG, hex::encode(k1.tag))
        .header(HEADER_PK, hex::encode(k1.write_pk))
        .header(HEADER_SIG, hex::encode(s1))
        .body(w1.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    let r1_json: lmk_proto::sf::PutResponse =
        serde_json::from_slice(&r1.bytes().await.unwrap()).unwrap();

    let (k2, w2, s2) = make_1mib(0xa2);
    let r2 = v4_client
        .post(&put_url)
        .header(HEADER_TAG, hex::encode(k2.tag))
        .header(HEADER_PK, hex::encode(k2.write_pk))
        .header(HEADER_SIG, hex::encode(s2))
        .body(w2)
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);

    // 3rd MiB from 127.0.0.1 hits per-source cap -> 507 Insufficient Storage with X-Lmk-Full: source.
    let (k3, w3, s3) = make_1mib(0xa3);
    let r3 = v4_client
        .post(&put_url)
        .header(HEADER_TAG, hex::encode(k3.tag))
        .header(HEADER_PK, hex::encode(k3.write_pk))
        .header(HEADER_SIG, hex::encode(s3))
        .body(w3)
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), 507);
    assert!(r3.headers().contains_key("retry-after"));
    assert_eq!(
        r3.headers().get(HEADER_FULL).and_then(|v| v.to_str().ok()),
        Some("source")
    );

    // Idempotent dedup of k1 from 127.0.0.1 still succeeds (200 OK, identical seq).
    let dedup = v4_client
        .post(&put_url)
        .header(HEADER_TAG, hex::encode(k1.tag))
        .header(HEADER_PK, hex::encode(k1.write_pk))
        .header(HEADER_SIG, hex::encode(s1))
        .body(w1)
        .send()
        .await
        .unwrap();
    assert_eq!(dedup.status(), 200);
    let dedup_json: lmk_proto::sf::PutResponse =
        serde_json::from_slice(&dedup.bytes().await.unwrap()).unwrap();
    assert_eq!(dedup_json, r1_json);

    // Distinct source (::1) still succeeds cleanly (200 OK).
    let (k4, w4, s4) = make_1mib(0xa4);
    let r4 = v6_client
        .post(&put_url)
        .header(HEADER_TAG, hex::encode(k4.tag))
        .header(HEADER_PK, hex::encode(k4.write_pk))
        .header(HEADER_SIG, hex::encode(s4))
        .body(w4)
        .send()
        .await
        .unwrap();
    assert_eq!(r4.status(), 200);

    // Verify source.key lives outside carrier.db and carrier.db stores only 32-byte HMAC source
    // hashes (1 IPv4 /32 row @ 2 MiB + 2 IPv6 rows [/64 and /48] @ 1 MiB each).
    assert_eq!(std::fs::read(state.join("source.key")).unwrap().len(), 32);
    let conn = rusqlite::Connection::open_with_flags(
        state.join("carrier.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let rows: Vec<(Vec<u8>, i64)> = conn
        .prepare("SELECT source_key, total_bytes FROM source_meta ORDER BY total_bytes DESC")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].1 as u64, 2 << 20);
    assert_eq!(rows[1].1 as u64, 1 << 20);
    assert_eq!(rows[2].1 as u64, 1 << 20);
    for (src_key, _) in &rows {
        assert_eq!(src_key.len(), 32);
        assert!(
            !src_key.windows(4).any(|w| w == [127, 0, 0, 1]),
            "raw IPv4 octets must never appear in source_key"
        );
    }

    server.abort();
}

/// Opus N1 / N2: Over live HTTPS, `507` emits accurate `X-Lmk-Full` headers (`tag`, `source`,
/// `disk`) with `Retry-After`, and `max_source_bytes: Some(0)` disables the per-source live-byte
/// cap cleanly (for reverse-proxy deployments).
#[tokio::test(flavor = "multi_thread")]
async fn http_507_emits_scoped_x_lmk_full_headers_and_zero_disables_source_cap() {
    let make_1mib = |keys: &CarrierKeys, fill: u8| {
        let wire = seal_v1(
            &keys.tag,
            &keys.outer_aead_key,
            &keys.nonce_key,
            SF_KIND_HELD_INLINE,
            &vec![fill; 512 << 10],
        )
        .unwrap();
        assert_eq!(wire.len(), SF_BUCKETS[4]); // 1 MiB
        let sig = sign_put(&keys.write_sk, &keys.tag, &wire);
        (wire, sig)
    };

    // 1. `X-Lmk-Full: tag` and `X-Lmk-Full: source` on a single live server.
    {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let (config, cert) = configure_with(
            &state,
            CarrierPolicy {
                disk: 16 << 20,
                min_free: Some(0),
                tag_bytes: 1 << 20,
                max_source_bytes: Some(2 << 20),
                ..CarrierPolicy::default()
            },
        );
        let https = config.https_port;
        let server = tokio::spawn(serve(config));
        wait_for_https(https).await;

        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(client_tls_h2(&cert))
            .no_proxy()
            .resolve("localhost", (Ipv4Addr::LOCALHOST, https).into())
            .build()
            .unwrap();
        let put_url = format!("https://localhost:{https}/sf/1/put");

        let k_tag = CarrierKeys::from_ikm(&[0xb1; 32]);
        let (w1, s1) = make_1mib(&k_tag, 1);
        let r1 = client
            .post(&put_url)
            .header(HEADER_TAG, hex::encode(k_tag.tag))
            .header(HEADER_PK, hex::encode(k_tag.write_pk))
            .header(HEADER_SIG, hex::encode(s1))
            .body(w1)
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), 200);

        // 2nd MiB on the SAME tag hits `tag_bytes` (1 MiB) while source (1/2 MiB) and disk (1/16 MiB)
        // have headroom -> 507 with `X-Lmk-Full: tag`.
        let (w2, s2) = make_1mib(&k_tag, 2);
        let r_tag_full = client
            .post(&put_url)
            .header(HEADER_TAG, hex::encode(k_tag.tag))
            .header(HEADER_PK, hex::encode(k_tag.write_pk))
            .header(HEADER_SIG, hex::encode(s2))
            .body(w2)
            .send()
            .await
            .unwrap();
        assert_eq!(r_tag_full.status(), 507);
        assert_eq!(
            r_tag_full.headers().get(HEADER_FULL).and_then(|v| v.to_str().ok()),
            Some("tag")
        );
        assert_eq!(
            r_tag_full.headers().get("retry-after").and_then(|v| v.to_str().ok()),
            Some("60")
        );

        // Upload 1 MiB to a 2nd tag (source now at 2/2 MiB), then a 3rd tag hits `X-Lmk-Full: source`.
        let k2 = CarrierKeys::from_ikm(&[0xb2; 32]);
        let (w3, s3) = make_1mib(&k2, 3);
        assert_eq!(
            client
                .post(&put_url)
                .header(HEADER_TAG, hex::encode(k2.tag))
                .header(HEADER_PK, hex::encode(k2.write_pk))
                .header(HEADER_SIG, hex::encode(s3))
                .body(w3)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );

        let k3 = CarrierKeys::from_ikm(&[0xb3; 32]);
        let (w4, s4) = make_1mib(&k3, 4);
        let r_src_full = client
            .post(&put_url)
            .header(HEADER_TAG, hex::encode(k3.tag))
            .header(HEADER_PK, hex::encode(k3.write_pk))
            .header(HEADER_SIG, hex::encode(s4))
            .body(w4)
            .send()
            .await
            .unwrap();
        assert_eq!(r_src_full.status(), 507);
        assert_eq!(
            r_src_full.headers().get(HEADER_FULL).and_then(|v| v.to_str().ok()),
            Some("source")
        );
        assert_eq!(
            r_src_full.headers().get("retry-after").and_then(|v| v.to_str().ok()),
            Some("60")
        );

        server.abort();
    }

    // 2. `max_source_bytes: Some(0)` disables per-source cap cleanly AND global cap emits `X-Lmk-Full: disk`.
    {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let (config, cert) = configure_with(
            &state,
            CarrierPolicy {
                disk: 3 << 20, // default disk/16 would only be 192 KiB; Some(0) disables source cap
                min_free: Some(0),
                max_source_bytes: Some(0),
                ..CarrierPolicy::default()
            },
        );
        let https = config.https_port;
        let server = tokio::spawn(serve(config));
        wait_for_https(https).await;

        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(client_tls_h2(&cert))
            .no_proxy()
            .resolve("localhost", (Ipv4Addr::LOCALHOST, https).into())
            .build()
            .unwrap();
        let put_url = format!("https://localhost:{https}/sf/1/put");

        // Single IPv4 source fills all 3 MiB across 3 distinct tags without hitting any source cap.
        for seed in [0xc1u8, 0xc2, 0xc3] {
            let k = CarrierKeys::from_ikm(&[seed; 32]);
            let (w, s) = make_1mib(&k, seed);
            let resp = client
                .post(&put_url)
                .header(HEADER_TAG, hex::encode(k.tag))
                .header(HEADER_PK, hex::encode(k.write_pk))
                .header(HEADER_SIG, hex::encode(s))
                .body(w)
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                200,
                "max_source_bytes=Some(0) must disable per-source cap (seed {seed})"
            );
        }

        // 4th MiB exceeds global `disk` (3 MiB) -> 507 with `X-Lmk-Full: disk`.
        let k4 = CarrierKeys::from_ikm(&[0xc4; 32]);
        let (w4, s4) = make_1mib(&k4, 0xc4);
        let r_disk_full = client
            .post(&put_url)
            .header(HEADER_TAG, hex::encode(k4.tag))
            .header(HEADER_PK, hex::encode(k4.write_pk))
            .header(HEADER_SIG, hex::encode(s4))
            .body(w4)
            .send()
            .await
            .unwrap();
        assert_eq!(r_disk_full.status(), 507);
        assert_eq!(
            r_disk_full.headers().get(HEADER_FULL).and_then(|v| v.to_str().ok()),
            Some("disk")
        );
        assert_eq!(
            r_disk_full.headers().get("retry-after").and_then(|v| v.to_str().ok()),
            Some("60")
        );

        server.abort();
    }
}

/// A-M1 (slow drain): A `/sf/1/pull` HTTP/2 client that keeps sending `WINDOW_UPDATE`s below
/// `pull_min_bytes_per_sec` after `pull_rate_grace` is cut off via `RST_STREAM` well before
/// `pull_chunk_stall` / `pull_resp_timeout`, immediately releasing its `Admission`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_slow_draining_pull_aborts_on_min_rate_and_releases_admission() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let carrier = CarrierPolicy {
        pull_resp_timeout: Duration::from_secs(60),
        pull_chunk_stall: Duration::from_secs(30),
        pull_rate_grace: Duration::from_millis(400),
        pull_min_bytes_per_sec: 1 << 20, // 1 MiB/s floor
        bytes_at_once: 5 << 20,
        bytes_at_once_in_all: 5 << 20,
        ..CarrierPolicy::default()
    };
    let (config, cert) = configure_with(&state, carrier);
    let https = config.https_port;
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    // Seed a 4 MiB blob (~4.0001 MiB pull response).
    let keys = CarrierKeys::from_ikm(&[0xe1; 32]);
    let big_wire = seal_v1(
        &keys.tag,
        &keys.outer_aead_key,
        &keys.nonce_key,
        SF_KIND_HELD_INLINE,
        &vec![0x7au8; (3 << 20) + 123],
    )
    .unwrap();
    assert_eq!(big_wire.len(), SF_BUCKETS[5]); // 4 MiB
    let sig = sign_put(&keys.write_sk, &keys.tag, &big_wire);

    let setup_client = h2_reqwest(&cert);
    let put_resp = setup_client
        .post(format!("https://localhost:{https}/sf/1/put"))
        .header(HEADER_TAG, hex::encode(keys.tag))
        .header(HEADER_PK, hex::encode(keys.write_pk))
        .header(HEADER_SIG, hex::encode(sig))
        .body(big_wire)
        .send()
        .await
        .unwrap();
    assert_eq!(put_resp.status(), 200);

    // Connect H2 client with 64 KiB stream window and drain ~1 chunk every 350 ms (~180 KiB/s << 1 MiB/s).
    let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, https))
        .await
        .unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_tls_h2(&cert)));
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .adaptive_window(false)
        .initial_stream_window_size(64 << 10)
        .initial_connection_window_size(2 << 20)
        .handshake::<_, Full<Bytes>>(TokioIo::new(tls))
        .await
        .unwrap();
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let pull_req_bytes = serde_json::to_vec(&PullRequest {
        tag: hex::encode(keys.tag),
        after: 0,
        limit: 16,
    })
    .unwrap();
    let pull_req = Request::builder()
        .method(Method::POST)
        .uri("/sf/1/pull")
        .header("host", "localhost")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(pull_req_bytes)))
        .unwrap();

    let started = std::time::Instant::now();
    let mut resp = sender.send_request(pull_req).await.unwrap();
    assert_eq!(resp.status(), 200);

    let mut failed = false;
    while started.elapsed() < Duration::from_secs(6) {
        match timeout(Duration::from_secs(4), resp.body_mut().frame()).await {
            Ok(Some(Ok(_frame))) => {
                tokio::time::sleep(Duration::from_millis(350)).await;
            }
            Ok(Some(Err(_))) => {
                failed = true;
                break;
            }
            Ok(None) => panic!("slow-draining pull completed instead of resetting"),
            Err(_) => panic!("slow-draining pull hung without resetting"),
        }
    }
    assert!(failed, "slow-draining pull was not reset on min drain rate");
    assert!(
        started.elapsed() < Duration::from_secs(6),
        "slow-draining pull took too long: {:?}",
        started.elapsed()
    );

    // Another client's 1 MiB PUT succeeds immediately after the reset, proving the 4 MiB Admission
    // was released (`4 MiB + 1 MiB + framing > 5 MiB`).
    let k2 = CarrierKeys::from_ikm(&[0xe2; 32]);
    let w2 = seal_v1(
        &k2.tag,
        &k2.outer_aead_key,
        &k2.nonce_key,
        SF_KIND_HELD_INLINE,
        &vec![0x88u8; 512 << 10],
    )
    .unwrap();
    assert_eq!(w2.len(), SF_BUCKETS[4]); // 1 MiB
    let s2 = sign_put(&k2.write_sk, &k2.tag, &w2);
    let ok_put = setup_client
        .post(format!("https://localhost:{https}/sf/1/put"))
        .header(HEADER_TAG, hex::encode(k2.tag))
        .header(HEADER_PK, hex::encode(k2.write_pk))
        .header(HEADER_SIG, hex::encode(s2))
        .body(w2)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_put.status(), 200);

    drop(sender);
    conn_task.abort();
    server.abort();
}

/// A-M1 (progressive release): As a 4 MiB `/sf/1/pull` streams its first ~2 MiB, `StreamBody`
/// progressively releases those bytes from `Admission`, allowing a concurrent 1 MiB pull within
/// a 4.5 MiB global budget to succeed mid-stream (`200`) where it returned `503` at stream start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pull_stream_progressively_releases_admission_as_chunks_drain() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let carrier = CarrierPolicy {
        pull_resp_timeout: Duration::from_secs(30),
        pull_chunk_stall: Duration::from_secs(10),
        pull_rate_grace: Duration::from_secs(5),
        pull_min_bytes_per_sec: 64 << 10,
        bytes_at_once: (4 << 20) + (512 << 10),
        bytes_at_once_in_all: (4 << 20) + (512 << 10),
        ..CarrierPolicy::default()
    };
    let (config, cert) = configure_with(&state, carrier);
    let https = config.https_port;
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    let setup_client = h2_reqwest(&cert);
    let k_big = CarrierKeys::from_ikm(&[0xe3; 32]);
    let w_big = seal_v1(
        &k_big.tag,
        &k_big.outer_aead_key,
        &k_big.nonce_key,
        SF_KIND_HELD_INLINE,
        &vec![0x33u8; (3 << 20) + 123],
    )
    .unwrap();
    assert_eq!(w_big.len(), SF_BUCKETS[5]); // 4 MiB
    let s_big = sign_put(&k_big.write_sk, &k_big.tag, &w_big);
    assert_eq!(
        setup_client
            .post(format!("https://localhost:{https}/sf/1/put"))
            .header(HEADER_TAG, hex::encode(k_big.tag))
            .header(HEADER_PK, hex::encode(k_big.write_pk))
            .header(HEADER_SIG, hex::encode(s_big))
            .body(w_big)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    let k_small = CarrierKeys::from_ikm(&[0xe4; 32]);
    let w_small = seal_v1(
        &k_small.tag,
        &k_small.outer_aead_key,
        &k_small.nonce_key,
        SF_KIND_HELD_INLINE,
        &vec![0x44u8; 512 << 10],
    )
    .unwrap();
    assert_eq!(w_small.len(), SF_BUCKETS[4]); // 1 MiB
    let s_small = sign_put(&k_small.write_sk, &k_small.tag, &w_small);
    assert_eq!(
        setup_client
            .post(format!("https://localhost:{https}/sf/1/put"))
            .header(HEADER_TAG, hex::encode(k_small.tag))
            .header(HEADER_PK, hex::encode(k_small.write_pk))
            .header(HEADER_SIG, hex::encode(s_small))
            .body(w_small.clone())
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, https))
        .await
        .unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_tls_h2(&cert)));
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .adaptive_window(false)
        .initial_stream_window_size(64 << 10)
        .initial_connection_window_size(2 << 20)
        .handshake::<_, Full<Bytes>>(TokioIo::new(tls))
        .await
        .unwrap();
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let pull_big = Request::builder()
        .method(Method::POST)
        .uri("/sf/1/pull")
        .header("host", "localhost")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(
            serde_json::to_vec(&PullRequest {
                tag: hex::encode(k_big.tag),
                after: 0,
                limit: 16,
            })
            .unwrap(),
        )))
        .unwrap();
    let mut big_resp = sender.send_request(pull_big).await.unwrap();
    assert_eq!(big_resp.status(), 200);

    // Before draining 2 MiB of the 4 MiB stream, the 4.5 MiB cap cannot fit a concurrent 1 MiB pull.
    let small_pull_body = serde_json::to_vec(&PullRequest {
        tag: hex::encode(k_small.tag),
        after: 0,
        limit: 16,
    })
    .unwrap();
    let blocked = setup_client
        .post(format!("https://localhost:{https}/sf/1/pull"))
        .body(small_pull_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), 503);

    // Drain at least 2.5 MiB from the 4 MiB response, releasing > 2 MiB of Admission budget.
    let mut drained = 0usize;
    while drained < (2 << 20) + (512 << 10) {
        let frame = big_resp.body_mut().frame().await.unwrap().unwrap();
        if let Ok(data) = frame.into_data() {
            drained += data.len();
        }
    }

    // While the 4 MiB pull is still open mid-stream, the 1 MiB pull now fits and succeeds (200)!
    let unblocked = setup_client
        .post(format!("https://localhost:{https}/sf/1/pull"))
        .body(small_pull_body)
        .send()
        .await
        .unwrap();
    assert_eq!(unblocked.status(), 200);
    let (_seq, _more, small_items) =
        decode_pull_response(&unblocked.bytes().await.unwrap()).unwrap();
    assert_eq!(small_items.len(), 1);
    assert_eq!(small_items[0].1, w_small);

    // Finish draining the 4 MiB stream cleanly.
    while let Some(frame) = big_resp.body_mut().frame().await {
        if let Ok(data) = frame.unwrap().into_data() {
            drained += data.len();
        }
    }
    assert!(drained > (4 << 20));

    drop(sender);
    conn_task.abort();
    server.abort();
}
