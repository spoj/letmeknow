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
        CarrierKeys, HEADER_PK, HEADER_SIG, HEADER_TAG, PullRequest, SF_BUCKETS,
        SF_KIND_HELD_INLINE, WatchRequest, WatchTag, seal_v1, sign_put,
    },
};
use lmk_serve::{CarrierPolicy, Certificate, ServeConfig, serve};
use rustls::pki_types::{CertificateDer, ServerName};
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

    let client = h2_reqwest(&cert);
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
