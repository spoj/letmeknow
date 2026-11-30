use std::{
    net::{Ipv4Addr, TcpListener},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use lmk_proto::sf::{
    CarrierKeys, HEADER_PK, HEADER_SIG, HEADER_STORE_EPOCH, HEADER_TAG, PullRequest, PutResponse,
    SF_BUCKETS, SF_KIND_HELD_INLINE, WatchRequest, WatchResponse, WatchTag, decode_pull_response,
    open_v1, seal_v1, sign_put,
};
use lmk_serve::{
    CarrierPolicy, Certificate, ServeConfig,
    carrier::{
        MailboxStore, POWER_LOSS_SEQ_BUMP, PutError, SF_RAM_DISK_DEFAULT, StoreConfig,
        store::{
            SQL_DEDUP, SQL_FAIR_VICTIM, SQL_GLOBAL_OLDEST, SQL_IDLE_TAGS, SQL_PULL_ITEMS,
            SQL_TAG_HEAD, SQL_TAG_OLDEST, SQL_TTL_EXPIRE,
        },
    },
    serve,
};
use rusqlite::{
    Connection,
    StatementStatus::{FullscanStep, Sort, VmStep},
    params, params_from_iter,
    types::Value,
};
use rustls::pki_types::CertificateDer;
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;

fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn h2_client(cert: &CertificateDer<'static>) -> reqwest::Client {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .no_proxy()
        .build()
        .unwrap()
}

fn self_signed_cert(dir: &Path) -> (Certificate, CertificateDer<'static>) {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let chain = dir.join("cert.pem");
    let key = dir.join("key.pem");
    std::fs::write(&chain, ck.cert.pem()).unwrap();
    std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();
    (Certificate::Files { chain, key }, ck.cert.der().clone())
}

async fn wait_for_https(port: u16) {
    for _ in 0..50 {
        if TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn carrier_put_pull_watch_round_trip_dedup_and_validation() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    lmk_membership::store::Store::initialize(&state).unwrap();
    let (cert_cfg, cert) = self_signed_cert(dir.path());

    let mut config = ServeConfig::new("localhost", &state);
    config.https_port = free_port();
    config.http_port = None;
    config.certificate = cert_cfg;
    let https = config.https_port;
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    let client = h2_client(&cert);
    let base = format!("https://localhost:{https}");
    let keys = CarrierKeys::from_ikm(&[0x33; 32]);
    let tag_hex = hex::encode(keys.tag);
    let pk_hex = hex::encode(keys.write_pk);

    // 1. Validation & CSRF guards.
    let wire0 = seal_v1(
        &keys.tag,
        &keys.outer_aead_key,
        &keys.nonce_key,
        SF_KIND_HELD_INLINE,
        b"msg-0",
    )
    .unwrap();
    let sig0 = sign_put(&keys.write_sk, &keys.tag, &wire0);

    // Method not allowed.
    let get_put = client.get(format!("{base}/sf/1/put")).send().await.unwrap();
    assert_eq!(get_put.status(), 405);
    assert_eq!(get_put.headers().get("allow").unwrap(), "POST");

    // Origin rejected.
    let origin_resp = client
        .post(format!("{base}/sf/1/put"))
        .header("origin", "https://evil.example")
        .header(HEADER_TAG, &tag_hex)
        .header(HEADER_PK, &pk_hex)
        .header(HEADER_SIG, hex::encode(sig0))
        .body(wire0.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(origin_resp.status(), 403);

    // Wrong tag binding rejected (403).
    let wrong_tag = hex::encode([0xffu8; 32]);
    let bad_tag_resp = client
        .post(format!("{base}/sf/1/put"))
        .header(HEADER_TAG, &wrong_tag)
        .header(HEADER_PK, &pk_hex)
        .header(HEADER_SIG, hex::encode(sig0))
        .body(wire0.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(bad_tag_resp.status(), 403);

    // Uppercase hex rejected (400).
    let upper_resp = client
        .post(format!("{base}/sf/1/put"))
        .header(HEADER_TAG, tag_hex.to_uppercase())
        .header(HEADER_PK, &pk_hex)
        .header(HEADER_SIG, hex::encode(sig0))
        .body(wire0.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(upper_resp.status(), 400);

    // Non-bucket length rejected (400).
    let non_bucket = vec![0u8; 1234];
    let bad_len_sig = sign_put(&keys.write_sk, &keys.tag, &non_bucket);
    let non_bucket_resp = client
        .post(format!("{base}/sf/1/put"))
        .header(HEADER_TAG, &tag_hex)
        .header(HEADER_PK, &pk_hex)
        .header(HEADER_SIG, hex::encode(bad_len_sig))
        .body(non_bucket)
        .send()
        .await
        .unwrap();
    assert_eq!(non_bucket_resp.status(), 400);

    // Bad Ed25519 signature rejected (403).
    let mut forged_sig = sig0;
    forged_sig[0] ^= 1;
    let forged_resp = client
        .post(format!("{base}/sf/1/put"))
        .header(HEADER_TAG, &tag_hex)
        .header(HEADER_PK, &pk_hex)
        .header(HEADER_SIG, hex::encode(forged_sig))
        .body(wire0.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(forged_resp.status(), 403);

    // 2. Valid PUT + idempotent dedup PUT.
    let put0 = client
        .post(format!("{base}/sf/1/put"))
        .header(HEADER_TAG, &tag_hex)
        .header(HEADER_PK, &pk_hex)
        .header(HEADER_SIG, hex::encode(sig0))
        .body(wire0.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(put0.status(), 200);
    assert_eq!(put0.version(), reqwest::Version::HTTP_2);
    assert_eq!(put0.headers().get("cache-control").unwrap(), "no-store");
    let store_epoch = put0
        .headers()
        .get(HEADER_STORE_EPOCH)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(store_epoch.len(), 16);
    let put0_json: PutResponse =
        serde_json::from_slice(&put0.bytes().await.unwrap()).unwrap();
    assert!(put0_json.seq >= 1);
    assert_eq!(put0_json.sha256, hex::encode(Sha256::digest(&wire0)));

    // Dedup returns identical seq & sha256.
    let dedup = client
        .post(format!("{base}/sf/1/put"))
        .header(HEADER_TAG, &tag_hex)
        .header(HEADER_PK, &pk_hex)
        .header(HEADER_SIG, hex::encode(sig0))
        .body(wire0.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(dedup.status(), 200);
    assert_eq!(
        serde_json::from_slice::<PutResponse>(&dedup.bytes().await.unwrap()).unwrap(),
        put0_json
    );

    // 3. Put 4 more items and verify pull pagination + empty pull.
    for i in 1..5u8 {
        let payload = format!("msg-{i}");
        let wire = seal_v1(
            &keys.tag,
            &keys.outer_aead_key,
            &keys.nonce_key,
            SF_KIND_HELD_INLINE,
            payload.as_bytes(),
        )
        .unwrap();
        let sig = sign_put(&keys.write_sk, &keys.tag, &wire);
        let resp = client
            .post(format!("{base}/sf/1/put"))
            .header(HEADER_TAG, &tag_hex)
            .header(HEADER_PK, &pk_hex)
            .header(HEADER_SIG, hex::encode(sig))
            .body(wire)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    }

    let mut after = 0u64;
    let mut collected = Vec::new();
    let mut pages = 0;
    loop {
        let resp = client
            .post(format!("{base}/sf/1/pull"))
            .body(
                serde_json::to_vec(&PullRequest {
                    tag: tag_hex.clone(),
                    after,
                    limit: 2,
                })
                .unwrap(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(
            resp.headers().get(HEADER_STORE_EPOCH).unwrap(),
            store_epoch.as_str()
        );
        let bytes = resp.bytes().await.unwrap();
        let (next_seq, has_more, items) = decode_pull_response(&bytes).unwrap();
        pages += 1;
        for (_, wire) in items {
            let (kind, inner) = open_v1(&keys.tag, &keys.outer_aead_key, &wire).unwrap();
            assert_eq!(kind, SF_KIND_HELD_INLINE);
            collected.push(String::from_utf8(inner).unwrap());
        }
        after = next_seq;
        if !has_more {
            break;
        }
    }
    assert_eq!(pages, 3);
    assert_eq!(collected, vec!["msg-0", "msg-1", "msg-2", "msg-3", "msg-4"]);

    // Empty pull at head returns 0 items and next_seq == after.
    let empty_pull = client
        .post(format!("{base}/sf/1/pull"))
        .body(
            serde_json::to_vec(&PullRequest {
                tag: tag_hex.clone(),
                after,
                limit: 10,
            })
            .unwrap(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(empty_pull.status(), 200);
    let (next_seq, has_more, items) =
        decode_pull_response(&empty_pull.bytes().await.unwrap()).unwrap();
    assert_eq!((next_seq, has_more, items.len()), (after, false, 0));

    // 4. Watch: immediate ready.
    let immediate_resp = client
        .post(format!("{base}/sf/1/watch"))
        .body(
            serde_json::to_vec(&WatchRequest {
                tags: vec![WatchTag {
                    tag: tag_hex.clone(),
                    after: 0,
                }],
                timeout_ms: 5_000,
            })
            .unwrap(),
        )
        .send()
        .await
        .unwrap();
    let immediate: WatchResponse =
        serde_json::from_slice(&immediate_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(immediate.ready.len(), 1);
    assert_eq!(immediate.ready[0].tag, tag_hex);
    assert_eq!(immediate.ready[0].head, after);

    // 5. Watch: live wake from concurrent PUT.
    let client2 = client.clone();
    let base2 = base.clone();
    let keys2 = keys.clone();
    let watch_task = tokio::spawn({
        let client = client.clone();
        let base = base.clone();
        let tag_hex = tag_hex.clone();
        async move {
            let resp = client
                .post(format!("{base}/sf/1/watch"))
                .body(
                    serde_json::to_vec(&WatchRequest {
                        tags: vec![WatchTag {
                            tag: tag_hex,
                            after,
                        }],
                        timeout_ms: 10_000,
                    })
                    .unwrap(),
                )
                .send()
                .await
                .unwrap();
            serde_json::from_slice::<WatchResponse>(&resp.bytes().await.unwrap()).unwrap()
        }
    });
    tokio::time::sleep(Duration::from_millis(120)).await;
    let wire5 = seal_v1(
        &keys2.tag,
        &keys2.outer_aead_key,
        &keys2.nonce_key,
        SF_KIND_HELD_INLINE,
        b"msg-live",
    )
    .unwrap();
    let sig5 = sign_put(&keys2.write_sk, &keys2.tag, &wire5);
    let put5_resp = client2
        .post(format!("{base2}/sf/1/put"))
        .header(HEADER_TAG, hex::encode(keys2.tag))
        .header(HEADER_PK, hex::encode(keys2.write_pk))
        .header(HEADER_SIG, hex::encode(sig5))
        .body(wire5)
        .send()
        .await
        .unwrap();
    let put5: PutResponse = serde_json::from_slice(&put5_resp.bytes().await.unwrap()).unwrap();
    let woken = tokio::time::timeout(Duration::from_secs(5), watch_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(woken.ready.len(), 1);
    assert_eq!(woken.ready[0].head, put5.seq);

    // 6. Watch: timeout returns empty `ready`.
    let timed_out_resp = client
        .post(format!("{base}/sf/1/watch"))
        .body(
            serde_json::to_vec(&WatchRequest {
                tags: vec![WatchTag {
                    tag: tag_hex,
                    after: put5.seq,
                }],
                timeout_ms: 100,
            })
            .unwrap(),
        )
        .send()
        .await
        .unwrap();
    let timed_out: WatchResponse =
        serde_json::from_slice(&timed_out_resp.bytes().await.unwrap()).unwrap();
    assert!(timed_out.ready.is_empty());

    server.abort();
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
                CASE WHEN i % 10 = 0 THEN 0 ELSE 4096 END, 100000 + i
         FROM n;
         WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<{population})
         INSERT INTO items (tag, sha256, size, created_at, wire)
         SELECT CAST(printf('%032d', i) AS BLOB), CAST(printf('s%031d', i) AS BLOB),
                4096, 100000 + i, zeroblob(64)
         FROM n;
         COMMIT;"
    ))
    .unwrap();

    // Insert one hot target tag and one idle tag matching every boundary query.
    let hot_tag = vec![0x77u8; 32];
    let hot_sha = vec![0x88u8; 32];
    let idle_tag = vec![0x99u8; 32];
    conn.execute(
        "INSERT INTO tag_meta (tag, head_seq, item_count, total_bytes, updated_at) VALUES (?1, 999999, 3, 20000000, 50)",
        [&hot_tag],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO tag_meta (tag, head_seq, item_count, total_bytes, updated_at) VALUES (?1, 10, 0, 0, 10)",
        [&idle_tag],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO items (tag, sha256, size, created_at, wire) VALUES (?1, ?2, 4096, 10, zeroblob(64))",
        params![hot_tag, hot_sha],
    )
    .unwrap();

    let batch_heads_sql = "SELECT tag, head_seq FROM tag_meta WHERE tag IN (?1, ?2)";
    let checks: Vec<(&str, &str, Vec<Value>, &str)> = vec![
        (
            "dedup",
            SQL_DEDUP,
            vec![Value::Blob(hot_tag.clone()), Value::Blob(hot_sha.clone())],
            "items_tag_sha256",
        ),
        (
            "pull_items",
            SQL_PULL_ITEMS,
            vec![Value::Blob(hot_tag.clone()), Value::Integer(0), Value::Integer(256)],
            "items_tag_id",
        ),
        (
            "tag_head",
            SQL_TAG_HEAD,
            vec![Value::Blob(hot_tag.clone())],
            "PRIMARY KEY",
        ),
        (
            "ttl_expire",
            SQL_TTL_EXPIRE,
            vec![Value::Integer(50), Value::Integer(1024)],
            "items_created_at",
        ),
        (
            "fair_victim",
            SQL_FAIR_VICTIM,
            vec![Value::Integer(1_000_000)],
            "tag_meta_by_bytes",
        ),
        (
            "tag_oldest",
            SQL_TAG_OLDEST,
            vec![Value::Blob(hot_tag.clone()), Value::Integer(256)],
            "items_tag_id",
        ),
        (
            "global_oldest",
            SQL_GLOBAL_OLDEST,
            vec![Value::Integer(128)],
            "items_created_at",
        ),
        (
            "idle_tags",
            SQL_IDLE_TAGS,
            vec![Value::Integer(50), Value::Integer(1024)],
            "tag_meta_idle",
        ),
        (
            "batch_heads",
            batch_heads_sql,
            vec![Value::Blob(hot_tag.clone()), Value::Blob(idle_tag.clone())],
            "PRIMARY KEY",
        ),
    ];

    for (name, sql, values, expected_idx) in checks {
        let plan: Vec<String> = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap()
            .query_map(params_from_iter(&values), |r| r.get(3))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        let plan = plan.join("; ");
        assert!(
            plan.contains("SEARCH") && plan.contains(expected_idx) && !plan.contains("TEMP"),
            "{name}: unexpected plan: {plan}"
        );
        let mut stmt = conn.prepare(sql).unwrap();
        stmt.query_map(params_from_iter(&values), |_| Ok(()))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        let fullscan = stmt.get_status(FullscanStep);
        let sort = stmt.get_status(Sort);
        let vm = stmt.get_status(VmStep);
        assert!(
            fullscan == 0 && sort == 0,
            "{name}: expected FullscanStep==0 && Sort==0, got fullscan={fullscan}, sort={sort}, vm={vm}; plan={plan}"
        );
    }

    // Negative control: dropping `items_created_at` MUST trigger a full scan >= population.
    conn.execute_batch("DROP INDEX items_created_at").unwrap();
    let mut stmt = conn.prepare(SQL_TTL_EXPIRE).unwrap();
    stmt.query_map(params![50i64, 1024i64], |_| Ok(()))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert!(
        stmt.get_status(FullscanStep) >= population as i32,
        "negative control must observe full scan after dropping index"
    );
}

#[test]
fn idle_tag_meta_gc_preserves_strictly_monotonic_autoincrement_seq() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = StoreConfig {
        sf_ttl: Duration::from_secs(3_600),
        ..StoreConfig::default()
    };
    let store = MailboxStore::open(Some(dir.path().to_path_buf()), cfg).unwrap();
    let tag = [0x42u8; 32];
    let blob1 = vec![1u8; SF_BUCKETS[0]];
    let sha1: [u8; 32] = Sha256::digest(&blob1).into();

    let t0 = 1_000_000u64;
    let r1 = store.put(&tag, &sha1, &blob1, t0, || true).unwrap();
    assert!(r1.is_new_tag);
    assert_eq!(r1.seq, 1);

    // Expire item at t0 + 2h -> item deleted, tag_meta stays (item_count = 0).
    let t_expire = t0 + 2 * 3_600 * 1_000;
    let m1 = store.maintain(t_expire).unwrap();
    assert_eq!(m1.expired_rows, 1);
    assert_eq!(m1.gc_tags, 0);
    assert_eq!(store.heads(&[tag]).unwrap(), vec![(tag, r1.seq)]);

    // After > 30 days idle, tag_meta row is GC'd.
    let t_gc = t_expire + 31 * 86_400 * 1_000;
    let m2 = store.maintain(t_gc).unwrap();
    assert_eq!(m2.gc_tags, 1);
    assert!(store.heads(&[tag]).unwrap().is_empty());

    // Next insert on the SAME tag MUST receive seq strictly greater than r1.seq (C7).
    let blob2 = vec![2u8; SF_BUCKETS[0]];
    let sha2: [u8; 32] = Sha256::digest(&blob2).into();
    let r2 = store.put(&tag, &sha2, &blob2, t_gc + 1_000, || true).unwrap();
    assert!(r2.is_new_tag);
    assert!(
        r2.seq > r1.seq,
        "seq must remain strictly greater after idle tag_meta GC: {} <= {}",
        r2.seq,
        r1.seq
    );
}

#[test]
fn fair_share_evicts_whale_and_sybil_falls_back_to_global_fifo_without_507() {
    // 1. Fair-share whale eviction protects small tags.
    let dir1 = tempfile::tempdir().unwrap();
    let cfg_whale = StoreConfig {
        sf_disk: 20 << 20, // 20 MiB ceiling -> cap 17 MiB, target 14 MiB
        sf_min_free: Some(0),
        fair_share_bytes: 2 << 20,
        ..StoreConfig::default()
    };
    let store = MailboxStore::open(Some(dir1.path().to_path_buf()), cfg_whale).unwrap();
    let mut now = 1_000_000u64;

    // 4 small tags: 256 KiB each (all well below fair share).
    let small_tags: Vec<[u8; 32]> = (1u8..=4).map(|i| [i; 32]).collect();
    for (idx, tag) in small_tags.iter().enumerate() {
        let mut wire = vec![idx as u8; SF_BUCKETS[3]]; // 256 KiB
        wire[0] = idx as u8;
        let sha: [u8; 32] = Sha256::digest(&wire).into();
        now += 10;
        store.put(tag, &sha, &wire, now, || true).unwrap();
    }

    // 1 whale tag: 16 MiB (16 x 1 MiB items).
    let whale_tag = [0xeeu8; 32];
    for i in 0u8..16 {
        let mut wire = vec![0xaa; SF_BUCKETS[4]]; // 1 MiB
        wire[0] = i;
        let sha: [u8; 32] = Sha256::digest(&wire).into();
        now += 10;
        store.put(&whale_tag, &sha, &wire, now, || true).unwrap();
    }

    // Add 4 more MiB on a new tag -> crosses 85% (17 MiB) and triggers fair-share eviction.
    let trigger_tag = [0xddu8; 32];
    for i in 0u8..4 {
        let mut wire = vec![0xbb; SF_BUCKETS[4]]; // 1 MiB
        wire[0] = i;
        let sha: [u8; 32] = Sha256::digest(&wire).into();
        now += 10;
        store.put(&trigger_tag, &sha, &wire, now, || true).unwrap();
    }

    // Every small tag's item MUST survive intact while whale lost items.
    for tag in &small_tags {
        let page = store.pull(tag, 0, 10).unwrap();
        assert_eq!(page.items.len(), 1, "small tag was wrongly evicted");
    }
    let whale_page = store.pull(&whale_tag, 0, 100).unwrap();
    assert!(
        whale_page.items.len() < 16,
        "whale tag should have been evicted, still has {} items",
        whale_page.items.len()
    );

    // 2. Anti-Sybil many-small-tags flood falls back to Phase B2 global FIFO and NEVER returns 507!
    let dir2 = tempfile::tempdir().unwrap();
    let cfg_sybil = StoreConfig {
        sf_disk: 4 << 20, // 4 MiB ceiling -> cap 3.4 MiB, target 2.8 MiB
        sf_min_free: Some(0),
        fair_share_bytes: 16 << 20,
        ..StoreConfig::default()
    };
    let sybil_store = MailboxStore::open(Some(dir2.path().to_path_buf()), cfg_sybil).unwrap();
    for i in 0u32..160 {
        let mut tag = [0u8; 32];
        tag[..4].copy_from_slice(&i.to_be_bytes());
        let mut wire = vec![0x55; SF_BUCKETS[2]]; // 64 KiB each -> 160 * 64 KiB = 10 MiB > 4 MiB
        wire[..4].copy_from_slice(&i.to_be_bytes());
        let sha: [u8; 32] = Sha256::digest(&wire).into();
        let res = sybil_store.put(&tag, &sha, &wire, 1_000_000 + u64::from(i) * 10, || true);
        assert!(
            !matches!(res, Err(PutError::StorageFull)),
            "Sybil flood stalled with 507 on tag {i}"
        );
        res.unwrap();
    }
    assert!(
        sybil_store.logical_bytes() <= (4 << 20),
        "logical bytes exceeded sf_disk: {}",
        sybil_store.logical_bytes()
    );
    // Earliest Sybil tag was evicted by global FIFO, newest survives.
    let first_tag = [0u8; 32];
    let mut last_tag = [0u8; 32];
    last_tag[..4].copy_from_slice(&159u32.to_be_bytes());
    assert!(sybil_store.pull(&first_tag, 0, 10).unwrap().items.is_empty());
    assert_eq!(sybil_store.pull(&last_tag, 0, 10).unwrap().items.len(), 1);
}

#[test]
fn maintenance_shrinks_db_and_wal_under_concurrent_ro_pulls() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = StoreConfig {
        sf_disk: 256 << 20,
        sf_min_free: Some(0),
        sf_ttl: Duration::from_secs(3_600),
        ..StoreConfig::default()
    };
    let store = Arc::new(MailboxStore::open(Some(dir.path().to_path_buf()), cfg).unwrap());
    let tag = [0x66u8; 32];
    let t0 = 10_000_000u64;

    // Insert 40 MiB of 1 MiB blobs.
    for i in 0u8..40 {
        let mut wire = vec![i.wrapping_mul(17); SF_BUCKETS[4]]; // 1 MiB
        wire[0] = i;
        let sha: [u8; 32] = Sha256::digest(&wire).into();
        store.put(&tag, &sha, &wire, t0 + u64::from(i), || true).unwrap();
    }
    let db_path = store.db_path().unwrap().to_path_buf();
    let wal_path = dir.path().join("carrier.db-wal");
    let before_size = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0)
        + std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    assert!(before_size >= (36 << 20), "expected >= 36 MiB before shrink, got {before_size}");

    // Spawn 2 concurrent RO pull threads while maintenance runs.
    let stop = Arc::new(AtomicBool::new(false));
    let mut readers = Vec::new();
    for _ in 0..2 {
        let s = store.clone();
        let stop = stop.clone();
        readers.push(std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let _ = s.pull(&tag, 0, 4).unwrap();
                std::thread::sleep(Duration::from_millis(5));
            }
        }));
    }

    // Expire all 40 MiB and run maintenance passes (each incremental_vacuum reclaims up to 32 MiB).
    let after_ttl = t0 + 2 * 3_600 * 1_000;
    let mut vacuumed_any = false;
    for _ in 0..8 {
        let report = store.maintain(after_ttl).unwrap();
        if report.vacuumed {
            vacuumed_any = true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    stop.store(true, Ordering::Relaxed);
    for r in readers {
        r.join().unwrap();
    }
    // One final maintenance pass with readers idle guarantees truncation even if a reader overlapped.
    for _ in 0..3 {
        let report = store.maintain(after_ttl).unwrap();
        if report.vacuumed {
            vacuumed_any = true;
        }
    }

    let after_size = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0)
        + std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    assert!(vacuumed_any, "incremental_vacuum never triggered");
    assert!(
        after_size < (4 << 20),
        "carrier.db + wal failed to shrink below 4 MiB: before={before_size}, after={after_size}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn carrier_only_mode_disables_membership_and_reports_null_in_health() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("carrier-only");
    let (cert_cfg, cert) = self_signed_cert(dir.path());

    // Note: NO Store::initialize() — carrier-only hosts have no membership authority.
    let mut config = ServeConfig::new("localhost", &state);
    config.https_port = free_port();
    config.http_port = None;
    config.certificate = cert_cfg;
    config.membership = None;
    config.carrier = Some(CarrierPolicy::default());
    let https = config.https_port;
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    let client = h2_client(&cert);
    let base = format!("https://localhost:{https}");

    // /.well-known/letmeknow.json and /membership/* return 404.
    assert_eq!(
        client
            .get(format!("{base}/.well-known/letmeknow.json"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        client
            .post(format!("{base}/membership/6/heads"))
            .body(r#"{"logs":[]}"#)
            .send()
            .await
            .unwrap()
            .status(),
        404
    );

    // /health reports "membership": null and roles {membership: false, carrier: true}.
    let health_resp = client.get(format!("{base}/health")).send().await.unwrap();
    let health: serde_json::Value =
        serde_json::from_slice(&health_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(health["version"], env!("CARGO_PKG_VERSION"));
    assert!(health["membership"].is_null(), "{health}");
    assert_eq!(health["roles"]["membership"], false);
    assert_eq!(health["roles"]["carrier"], true);

    // /sf/1/put + /sf/1/pull still work cleanly.
    let keys = CarrierKeys::from_ikm(&[0x91; 32]);
    let wire = seal_v1(
        &keys.tag,
        &keys.outer_aead_key,
        &keys.nonce_key,
        SF_KIND_HELD_INLINE,
        b"carrier-only-ok",
    )
    .unwrap();
    let sig = sign_put(&keys.write_sk, &keys.tag, &wire);
    let put = client
        .post(format!("{base}/sf/1/put"))
        .header(HEADER_TAG, hex::encode(keys.tag))
        .header(HEADER_PK, hex::encode(keys.write_pk))
        .header(HEADER_SIG, hex::encode(sig))
        .body(wire)
        .send()
        .await
        .unwrap();
    assert_eq!(put.status(), 200);

    server.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn ram_only_carrier_creates_no_db_file_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("ram-state");
    let (cert_cfg, cert) = self_signed_cert(dir.path());

    let mut config = ServeConfig::new("localhost", &state);
    config.https_port = free_port();
    config.http_port = None;
    config.certificate = cert_cfg;
    config.membership = None;
    config.carrier = Some(CarrierPolicy {
        ram_only: true,
        disk: 32 << 20,
        ..CarrierPolicy::default()
    });
    let https = config.https_port;
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    let client = h2_client(&cert);
    let base = format!("https://localhost:{https}");
    let keys = CarrierKeys::from_ikm(&[0xa7; 32]);
    let wire = seal_v1(
        &keys.tag,
        &keys.outer_aead_key,
        &keys.nonce_key,
        SF_KIND_HELD_INLINE,
        b"ram-only-msg",
    )
    .unwrap();
    let sig = sign_put(&keys.write_sk, &keys.tag, &wire);
    let put = client
        .post(format!("{base}/sf/1/put"))
        .header(HEADER_TAG, hex::encode(keys.tag))
        .header(HEADER_PK, hex::encode(keys.write_pk))
        .header(HEADER_SIG, hex::encode(sig))
        .body(wire)
        .send()
        .await
        .unwrap();
    assert_eq!(put.status(), 200);
    assert!(!state.join("carrier.db").exists());

    server.abort();
}

#[test]
fn pull_with_high_bit_after_values_does_not_wrap_signed_i64() {
    let dir = tempfile::tempdir().unwrap();
    let store = MailboxStore::open(Some(dir.path().to_path_buf()), StoreConfig::default()).unwrap();
    let tag = [0x51u8; 32];
    for i in 0u8..3 {
        let mut wire = vec![i; SF_BUCKETS[0]];
        wire[0] = i;
        let sha: [u8; 32] = Sha256::digest(&wire).into();
        store.put(&tag, &sha, &wire, 1_000_000 + u64::from(i), || true).unwrap();
    }

    for after in [u64::MAX, (i64::MAX as u64) + 1] {
        let page = store.pull(&tag, after, 16).unwrap();
        assert!(
            page.items.is_empty(),
            "after={after} wrapped into negative i64 and returned {} items",
            page.items.len()
        );
        assert!(!page.has_more);
        assert_eq!(page.next_seq, after);
    }
}

#[test]
fn under_soft_floor_triggers_phase_b2_global_fifo_even_below_logical_target() {
    let dir = tempfile::tempdir().unwrap();
    // Seed 16 small tags (256 KiB each = 4 MiB total) well below 70% of 64 MiB (44.8 MiB).
    let seed_cfg = StoreConfig {
        sf_disk: 64 << 20,
        sf_min_free: Some(0),
        fair_share_bytes: 16 << 20,
        ..StoreConfig::default()
    };
    let store = MailboxStore::open(Some(dir.path().to_path_buf()), seed_cfg).unwrap();
    for i in 0u8..16 {
        let tag = [i + 1; 32];
        let mut wire = vec![i; SF_BUCKETS[3]]; // 256 KiB
        wire[0] = i;
        let sha: [u8; 32] = Sha256::digest(&wire).into();
        store
            .put(&tag, &sha, &wire, 1_000_000 + u64::from(i) * 10, || true)
            .unwrap();
    }
    let seeded_bytes = store.logical_bytes();
    assert_eq!(seeded_bytes, 16 * (SF_BUCKETS[3] as u64));
    drop(store);

    // Reopen with a deterministic space_probe simulating 10 GiB total, 1022 MiB free,
    // soft_floor = 1024 MiB (hard_floor = 512 MiB < 1022 MiB free):
    // under_soft = true, need_soft = 2 MiB + incoming (256 KiB) = 2.25 MiB <= 4 MiB logical_bytes.
    let soft_over = 2u64 << 20;
    let soft_floor = 1u64 << 30;
    let sim_free = soft_floor - soft_over;
    let sim_total = 10u64 << 30;

    let under_soft_cfg = StoreConfig {
        sf_disk: 64 << 20,
        sf_min_free: Some(soft_floor),
        fair_share_bytes: 16 << 20,
        space_probe: Some(Arc::new(move || Ok((sim_free, sim_total)))),
        ..StoreConfig::default()
    };
    let store = MailboxStore::open(Some(dir.path().to_path_buf()), under_soft_cfg).unwrap();
    let incoming_tag = [0xfeu8; 32];
    let incoming_wire = vec![0xfe; SF_BUCKETS[3]]; // 256 KiB
    let incoming_sha: [u8; 32] = Sha256::digest(&incoming_wire).into();
    let res = store
        .put(&incoming_tag, &incoming_sha, &incoming_wire, 2_000_000, || true)
        .unwrap();
    assert!(res.is_new_tag);

    // Phase B2 must have evicted at least `need_soft >= 2.25 MiB` (9 x 256 KiB items), leaving <= 2 MiB.
    let evicted_bytes = seeded_bytes + (incoming_wire.len() as u64) - store.logical_bytes();
    assert!(
        evicted_bytes >= soft_over + (incoming_wire.len() as u64),
        "expected Phase B2 eviction >= {} under soft floor, got {} (logical_bytes={})",
        soft_over + (incoming_wire.len() as u64),
        evicted_bytes,
        store.logical_bytes()
    );
    // Earliest small tag was evicted FIFO while the newly inserted tag is present.
    assert!(store.pull(&[1u8; 32], 0, 10).unwrap().items.is_empty());
    assert_eq!(store.pull(&incoming_tag, 0, 10).unwrap().items.len(), 1);
}

#[test]
fn reopen_bumps_sqlite_sequence_for_power_loss_monotonicity() {
    // 1. Reopening after an insert bumps seq by >= POWER_LOSS_SEQ_BUMP.
    let dir = tempfile::tempdir().unwrap();
    let cfg = StoreConfig {
        sf_disk: 16 << 20,
        sf_min_free: Some(0),
        ..StoreConfig::default()
    };
    let tag = [0x31u8; 32];
    let blob1 = vec![1u8; SF_BUCKETS[0]];
    let sha1: [u8; 32] = Sha256::digest(&blob1).into();
    let store1 = MailboxStore::open(Some(dir.path().to_path_buf()), cfg.clone()).unwrap();
    let r1 = store1.put(&tag, &sha1, &blob1, 1_000_000, || true).unwrap();
    drop(store1);

    let store2 = MailboxStore::open(Some(dir.path().to_path_buf()), cfg.clone()).unwrap();
    let blob2 = vec![2u8; SF_BUCKETS[0]];
    let sha2: [u8; 32] = Sha256::digest(&blob2).into();
    let r2 = store2.put(&tag, &sha2, &blob2, 1_001_000, || true).unwrap();
    assert!(
        r2.seq >= r1.seq + POWER_LOSS_SEQ_BUMP,
        "expected power-loss reopen bump >= {POWER_LOSS_SEQ_BUMP}, got {} -> {}",
        r1.seq,
        r2.seq
    );
    drop(store2);

    // 2. Reopening a fresh DB before any insert (0 rows in sqlite_sequence) ALSO bumps seq
    //    so the very first insert gets `seq > POWER_LOSS_SEQ_BUMP`.
    let dir_empty = tempfile::tempdir().unwrap();
    let fresh = MailboxStore::open(Some(dir_empty.path().to_path_buf()), cfg.clone()).unwrap();
    drop(fresh);
    let reopened = MailboxStore::open(Some(dir_empty.path().to_path_buf()), cfg).unwrap();
    let first = reopened.put(&tag, &sha1, &blob1, 1_000_000, || true).unwrap();
    assert!(
        first.seq > POWER_LOSS_SEQ_BUMP,
        "expected first insert after empty reopen to get seq > {POWER_LOSS_SEQ_BUMP}, got {}",
        first.seq
    );
}

#[test]
fn dedup_refreshes_created_at_and_expired_dedup_ghost_inserts_fresh() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = StoreConfig {
        sf_disk: 16 << 20,
        sf_min_free: Some(0),
        sf_ttl: Duration::from_secs(3_600),
        ..StoreConfig::default()
    };
    let store = MailboxStore::open(Some(dir.path().to_path_buf()), cfg).unwrap();
    let tag = [0x44u8; 32];
    let blob = vec![7u8; SF_BUCKETS[0]];
    let sha: [u8; 32] = Sha256::digest(&blob).into();

    let t0 = 10_000_000u64;
    let r1 = store.put(&tag, &sha, &blob, t0, || true).unwrap();
    assert!(!r1.deduplicated);

    // Re-upload at t0 + 40m (before 1h TTL) -> dedup hit refreshes created_at.
    let t_refresh = t0 + 40 * 60_000;
    let r_dedup = store.put(&tag, &sha, &blob, t_refresh, || true).unwrap();
    assert!(r_dedup.deduplicated);
    assert_eq!(r_dedup.seq, r1.seq);

    // At t0 + 70m (past original TTL, within refreshed TTL), item survives maintain().
    let m1 = store.maintain(t0 + 70 * 60_000).unwrap();
    assert_eq!(m1.expired_rows, 0);
    assert_eq!(store.pull(&tag, 0, 10).unwrap().items.len(), 1);

    // At t0 + 200m (past refreshed TTL, without running maintain yet), re-uploading purges the
    // expired dedup ghost and inserts fresh with strictly greater seq.
    let t_expired = t0 + 200 * 60_000;
    let r2 = store.put(&tag, &sha, &blob, t_expired, || true).unwrap();
    assert!(!r2.deduplicated);
    assert!(
        r2.seq > r1.seq,
        "expired ghost re-upload must allocate fresh seq: {} <= {}",
        r2.seq,
        r1.seq
    );
    assert_eq!(store.pull(&tag, 0, 10).unwrap().items.len(), 1);
}

#[test]
fn freelist_aware_soft_floor_avoids_flush_and_unrecoverable_pressure_returns_507_without_wiping() {
    use std::sync::atomic::AtomicU64;

    let dir = tempfile::tempdir().unwrap();
    let simulated_free = Arc::new(AtomicU64::new(5 << 30)); // Start with 5 GiB free on 10 GiB fs.
    let fs_total = 10u64 << 30;
    let probe_free = simulated_free.clone();
    let cfg = StoreConfig {
        sf_disk: 64 << 20,
        sf_min_free: Some(1 << 30), // soft = 1 GiB, hard = 512 MiB
        sf_ttl: Duration::from_secs(3_600),
        space_probe: Some(Arc::new(move || {
            Ok((probe_free.load(Ordering::Relaxed), fs_total))
        })),
        ..StoreConfig::default()
    };
    let store = MailboxStore::open(Some(dir.path().to_path_buf()), cfg).unwrap();

    // Seed 8 MiB of old items at t0 (will expire into SQLite freelist) + 4 MiB of live items at t1.
    let t0 = 10_000_000u64;
    let t1 = t0 + 50 * 60_000;
    let old_tag = [0x11u8; 32];
    for i in 0u8..8 {
        let mut wire = vec![i; SF_BUCKETS[4]]; // 1 MiB
        wire[0] = i;
        let sha: [u8; 32] = Sha256::digest(&wire).into();
        store.put(&old_tag, &sha, &wire, t0 + u64::from(i), || true).unwrap();
    }
    let live_tag = [0x22u8; 32];
    for i in 0u8..4 {
        let mut wire = vec![0x80 + i; SF_BUCKETS[4]]; // 1 MiB
        wire[0] = i;
        let sha: [u8; 32] = Sha256::digest(&wire).into();
        store.put(&live_tag, &sha, &wire, t1 + u64::from(i), || true).unwrap();
    }

    // Step 1: Drop fs_free to 1022 MiB (2 MiB below 1 GiB soft floor) at t0 + 65m:
    // Phase A deletes the 8 MiB of expired old_tag rows -> ~8 MiB moves onto SQLite freelist.
    let t2 = t0 + 65 * 60_000;
    simulated_free.store(1022 << 20, Ordering::Relaxed);
    let probe_tag = [0x33u8; 32];
    let b1 = vec![0x33u8; SF_BUCKETS[0]]; // 4 KiB
    let s1: [u8; 32] = Sha256::digest(&b1).into();
    let r1 = store.put(&probe_tag, &s1, &b1, t2, || true).unwrap();
    assert!(r1.trigger_maintain, "soft-floor eviction must wake maintenance");
    assert_eq!(store.pull(&live_tag, 0, 10).unwrap().items.len(), 4);

    // Step 2 (Ample freelist): Now ~8 MiB is on freelist while fs_free is still 1020 MiB
    // (4 MiB below 1 GiB soft floor). `effective_free = 1020 + 8 = 1028 MiB >= 1024 MiB`,
    // so the next PUT MUST succeed with `trigger_maintain == true` and ZERO eviction of `live_tag`!
    simulated_free.store(1020 << 20, Ordering::Relaxed);
    let b2 = vec![0x34u8; SF_BUCKETS[0]];
    let s2: [u8; 32] = Sha256::digest(&b2).into();
    let r2 = store.put(&probe_tag, &s2, &b2, t2 + 10, || true).unwrap();
    assert!(r2.trigger_maintain);
    assert_eq!(
        store.pull(&live_tag, 0, 10).unwrap().items.len(),
        4,
        "ample freelist must prevent flushing live rows"
    );

    // Step 3 (Unrecoverable hard-floor pressure): fs_free drops to 400 MiB (< 512 MiB hard floor).
    // New PUT MUST return 507 (StorageFull) WITHOUT wiping any live rows, while a live dedup
    // re-upload remains strictly read-only and succeeds without refreshing created_at!
    simulated_free.store(400 << 20, Ordering::Relaxed);
    let b3 = vec![0x35u8; SF_BUCKETS[0]];
    let s3: [u8; 32] = Sha256::digest(&b3).into();
    assert!(matches!(
        store.put(&probe_tag, &s3, &b3, t2 + 20, || true),
        Err(PutError::StorageFull)
    ));
    let dedup_at_hard_floor = store
        .put(&probe_tag, &s2, &b2, t2 + 30 * 60_000, || true)
        .unwrap();
    assert!(dedup_at_hard_floor.deduplicated);
    assert_eq!(dedup_at_hard_floor.seq, r2.seq);
    assert_eq!(
        store.pull(&live_tag, 0, 10).unwrap().items.len(),
        4,
        "unrecoverable hard-floor 507 must NOT wipe carrier.db"
    );

    // Verify `b2`'s `created_at` was NOT bumped during hard-floor dedup (it expires at t2 + 65m,
    // not t2 + 95m) and that urgent maintenance vacuums even small (< 512 page) freelists.
    simulated_free.store(5 << 30, Ordering::Relaxed);
    let m_small = store.maintain_urgent(t2 + 65 * 60_000, true).unwrap();
    assert!(m_small.expired_rows >= 2, "b1/b2 should expire without hard-floor refresh");
    assert!(m_small.vacuumed, "urgent maintain must vacuum whenever freelist > 0");
}

#[test]
fn startup_fails_closed_when_sf_disk_exceeds_partition_and_ram_only_clamps_default() {
    let dir = tempfile::tempdir().unwrap();
    // Simulate a 10 GiB VPS with default 16 GiB sf_disk -> must fail closed at open().
    let bad_cfg = StoreConfig {
        space_probe: Some(Arc::new(|| Ok((8 << 30, 10 << 30)))),
        ..StoreConfig::default()
    };
    assert!(MailboxStore::open(Some(dir.path().to_path_buf()), bad_cfg).is_err());

    // ram_only with untouched 16 GiB default clamps safely to 512 MiB.
    let ram_cfg = StoreConfig {
        ram_only: true,
        ..StoreConfig::default()
    };
    let ram_store = MailboxStore::open(None, ram_cfg).unwrap();
    assert_eq!(ram_store.config().sf_disk, SF_RAM_DISK_DEFAULT);

    // CarrierPolicy::ram_only_default() also sets 512 MiB.
    let pol = CarrierPolicy::ram_only_default();
    assert!(pol.ram_only);
    assert_eq!(pol.disk, SF_RAM_DISK_DEFAULT);
}

#[test]
fn sybil_4k_tags_do_not_collapse_fair_active_tags() {
    let store = MailboxStore::open(
        None,
        StoreConfig {
            ram_only: true,
            sf_disk: 16 << 20,
            ..StoreConfig::default()
        },
    )
    .unwrap();

    // 100 distinct 4 KiB Sybil tags do not contribute to `fair_active_tags`.
    for i in 0u32..100 {
        let mut tag = [0u8; 32];
        tag[..4].copy_from_slice(&i.to_be_bytes());
        let mut wire = vec![1u8; SF_BUCKETS[0]]; // 4 KiB
        wire[..4].copy_from_slice(&i.to_be_bytes());
        let sha: [u8; 32] = Sha256::digest(&wire).into();
        store.put(&tag, &sha, &wire, 1_000_000 + u64::from(i), || true).unwrap();
    }
    assert_eq!(store.active_tags(), 100);
    assert_eq!(store.fair_active_tags(), 0);

    // Two real 64 KiB tags increment `fair_active_tags` to 2.
    for i in 0u8..2 {
        let tag = [0xa0 + i; 32];
        let wire = vec![0xa0 + i; SF_BUCKETS[2]]; // 64 KiB
        let sha: [u8; 32] = Sha256::digest(&wire).into();
        store.put(&tag, &sha, &wire, 2_000_000 + u64::from(i), || true).unwrap();
    }
    assert_eq!(store.active_tags(), 102);
    assert_eq!(store.fair_active_tags(), 2);
}

#[test]
fn hard_floor_storage_full_does_not_consume_new_tag_quota() {
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let simulated_free = Arc::new(AtomicU64::new(5 << 30)); // 5 GiB free on 10 GiB fs.
    let fs_total = 10u64 << 30;
    let probe_free = simulated_free.clone();
    let cfg = StoreConfig {
        sf_disk: 64 << 20,
        sf_min_free: Some(1 << 30), // soft = 1 GiB, hard = 512 MiB
        space_probe: Some(Arc::new(move || {
            Ok((probe_free.load(Ordering::Relaxed), fs_total))
        })),
        ..StoreConfig::default()
    };
    let store = MailboxStore::open(Some(dir.path().to_path_buf()), cfg).unwrap();

    // Breach hard floor (400 MiB < 512 MiB): repeated PUTs on brand-new tags MUST return
    // `StorageFull` without ever invoking `allow_new_tag`.
    simulated_free.store(400 << 20, Ordering::Relaxed);
    let new_tag_calls = AtomicUsize::new(0);
    for i in 0u8..5 {
        let tag = [0xe0 + i; 32];
        let wire = vec![0xe0 + i; SF_BUCKETS[0]]; // 4 KiB
        let sha: [u8; 32] = Sha256::digest(&wire).into();
        let err = store
            .put(&tag, &sha, &wire, 1_000_000 + u64::from(i), || {
                new_tag_calls.fetch_add(1, Ordering::Relaxed);
                true
            })
            .unwrap_err();
        assert!(matches!(err, PutError::StorageFull), "expected StorageFull, got {err:?}");
    }
    assert_eq!(
        new_tag_calls.load(Ordering::Relaxed),
        0,
        "StorageFull must never call or consume allow_new_tag"
    );

    // Once disk space recovers, the brand-new tag succeeds and consumes exactly 1 new-tag slot.
    simulated_free.store(5 << 30, Ordering::Relaxed);
    let tag = [0xe0u8; 32];
    let wire = vec![0xe0u8; SF_BUCKETS[0]];
    let sha: [u8; 32] = Sha256::digest(&wire).into();
    let res = store
        .put(&tag, &sha, &wire, 2_000_000, || {
            new_tag_calls.fetch_add(1, Ordering::Relaxed);
            true
        })
        .unwrap();
    assert!(res.is_new_tag);
    assert_eq!(new_tag_calls.load(Ordering::Relaxed), 1);
}
