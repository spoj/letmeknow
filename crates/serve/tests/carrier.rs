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
        FullScope, MailboxStore, POWER_LOSS_SEQ_BUMP, PutError, SF_RAM_DISK_DEFAULT, StoreConfig,
        store::{
            SQL_DEDUP, SQL_IDLE_TAGS, SQL_PULL_ITEMS, SQL_SOURCE_BYTES, SQL_SOURCE_TTL_EXPIRE,
            SQL_TAG_HEAD, SQL_TAG_TTL_EXPIRE, SQL_TTL_EXPIRE,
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
         INSERT INTO source_meta (source_key, total_bytes)
         SELECT CAST(printf('k%031d', i) AS BLOB), 4096
         FROM n;
         WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<{population})
         INSERT INTO items (tag, sha256, size, created_at, wire, source_key)
         SELECT CAST(printf('%032d', i) AS BLOB), CAST(printf('s%031d', i) AS BLOB),
                4096, 100000 + i, zeroblob(64), CAST(printf('k%031d', i) AS BLOB)
         FROM n;
         COMMIT;"
    ))
    .unwrap();

    // Insert one hot target tag, hot source, and one idle tag matching every boundary query.
    let hot_tag = vec![0x77u8; 32];
    let hot_sha = vec![0x88u8; 32];
    let hot_src = vec![0x66u8; 32];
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
        "INSERT INTO source_meta (source_key, total_bytes) VALUES (?1, 4096)",
        [&hot_src],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO items (tag, sha256, size, created_at, wire, source_key) VALUES (?1, ?2, 4096, 10, zeroblob(64), ?3)",
        params![hot_tag, hot_sha, hot_src],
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
            "tag_ttl_expire",
            SQL_TAG_TTL_EXPIRE,
            vec![
                Value::Blob(hot_tag.clone()),
                Value::Integer(50),
                Value::Integer(1024),
            ],
            "items_tag_created_at",
        ),
        (
            "source_ttl_expire",
            SQL_SOURCE_TTL_EXPIRE,
            vec![
                Value::Blob(hot_src.clone()),
                Value::Integer(50),
                Value::Integer(1024),
            ],
            "items_source_created_at",
        ),
        (
            "source_bytes",
            SQL_SOURCE_BYTES,
            vec![Value::Blob(hot_src.clone())],
            "PRIMARY KEY",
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
fn disk_and_tag_caps_return_507_preserving_unexpired_rows_until_ttl_expiry() {
    use std::sync::atomic::AtomicUsize;

    // 1. Global `sf_disk` cap: refuses new writes with 507 once full of unexpired rows,
    //    preserves every unexpired row, allows idempotent dedup, never consumes `allow_new_tag`,
    //    and accepts new writes once TTL-expired rows can be reclaimed.
    let dir1 = tempfile::tempdir().unwrap();
    let cfg_disk = StoreConfig {
        sf_disk: 4 << 20, // 4 MiB ceiling
        sf_min_free: Some(0),
        sf_ttl: Duration::from_secs(3_600),
        ..StoreConfig::default()
    };
    let store = MailboxStore::open(Some(dir1.path().to_path_buf()), cfg_disk).unwrap();
    let t0 = 10_000_000u64;

    let mut seeded = Vec::new();
    for i in 1u8..=4 {
        let tag = [i; 32];
        let mut wire = vec![i; SF_BUCKETS[4]]; // 1 MiB each -> 4 MiB == sf_disk
        wire[0] = i;
        let sha: [u8; 32] = Sha256::digest(&wire).into();
        let res = store.put(&tag, &sha, &wire, t0 + u64::from(i) * 10, || true).unwrap();
        seeded.push((tag, sha, wire, res.seq));
    }
    assert_eq!(store.logical_bytes(), 4 << 20);

    // Unexpired 5th MiB on a brand-new tag returns StorageFull without consuming `allow_new_tag`.
    let overflow_tag = [0xeeu8; 32];
    let overflow_wire = vec![0xee; SF_BUCKETS[4]];
    let overflow_sha: [u8; 32] = Sha256::digest(&overflow_wire).into();
    let new_tag_calls = AtomicUsize::new(0);
    let err = store
        .put(&overflow_tag, &overflow_sha, &overflow_wire, t0 + 1_000, || {
            new_tag_calls.fetch_add(1, Ordering::Relaxed);
            true
        })
        .unwrap_err();
    assert!(matches!(err, PutError::StorageFull { .. }), "expected StorageFull, got {err:?}");
    assert_eq!(new_tag_calls.load(Ordering::Relaxed), 0);

    // Every unexpired seeded row survives intact.
    for (tag, _, _, _) in &seeded {
        assert_eq!(store.pull(tag, 0, 10).unwrap().items.len(), 1);
    }
    assert_eq!(store.logical_bytes(), 4 << 20);

    // Idempotent dedup still succeeds even at 100% capacity.
    let (ref tag0, ref sha0, ref wire0, seq0) = seeded[0];
    let dedup = store.put(tag0, sha0, wire0, t0 + 2_000, || panic!("dedup must not call allow_new_tag")).unwrap();
    assert!(dedup.deduplicated);
    assert_eq!(dedup.seq, seq0);

    // After TTL elapses (beyond refreshed tag0 as well), new PUT expires old rows and succeeds.
    let after_ttl = t0 + 2 * 3_600 * 1_000;
    let res = store
        .put(&overflow_tag, &overflow_sha, &overflow_wire, after_ttl, || {
            new_tag_calls.fetch_add(1, Ordering::Relaxed);
            true
        })
        .unwrap();
    assert!(res.is_new_tag);
    assert_eq!(new_tag_calls.load(Ordering::Relaxed), 1);
    assert_eq!(store.pull(&overflow_tag, 0, 10).unwrap().items.len(), 1);

    // 2. Per-tag `tag_items` and `tag_bytes` caps preserve unexpired rows and expire only
    //    TTL-expired rows on that tag.
    let dir2 = tempfile::tempdir().unwrap();
    let cfg_tag = StoreConfig {
        sf_disk: 16 << 20,
        sf_min_free: Some(0),
        sf_ttl: Duration::from_secs(3_600),
        tag_items: 3,
        tag_bytes: 2 * (SF_BUCKETS[2] as u64), // 128 KiB
        ..StoreConfig::default()
    };
    let tag_store = MailboxStore::open(Some(dir2.path().to_path_buf()), cfg_tag).unwrap();

    // 2a. `tag_items` cap (3 x 4 KiB = 12 KiB < 128 KiB).
    let tag_a = [0xa1u8; 32];
    let mut a_items = Vec::new();
    for (idx, ts) in [t0, t0 + 60_000, t0 + 120_000].into_iter().enumerate() {
        let mut wire = vec![idx as u8; SF_BUCKETS[0]]; // 4 KiB
        wire[0] = idx as u8;
        let sha: [u8; 32] = Sha256::digest(&wire).into();
        let r = tag_store.put(&tag_a, &sha, &wire, ts, || true).unwrap();
        a_items.push((sha, wire, r.seq));
    }
    let a4 = vec![4u8; SF_BUCKETS[0]];
    let a4_sha: [u8; 32] = Sha256::digest(&a4).into();
    assert!(matches!(
        tag_store.put(&tag_a, &a4_sha, &a4, t0 + 180_000, || true),
        Err(PutError::StorageFull { .. })
    ));
    assert_eq!(tag_store.pull(&tag_a, 0, 10).unwrap().items.len(), 3);
    // Dedup still succeeds at per-tag item cap.
    let a_dedup = tag_store.put(&tag_a, &a_items[1].0, &a_items[1].1, t0 + 180_000, || true).unwrap();
    assert!(a_dedup.deduplicated);
    assert_eq!(a_dedup.seq, a_items[1].2);
    // Once only item 0 has expired (`t0 + 3600s + 10s`), PUT expires item 0 and keeps items 1 & 2.
    let t_one_expired = t0 + 3_600 * 1_000 + 10_000;
    let a4_ok = tag_store.put(&tag_a, &a4_sha, &a4, t_one_expired, || true).unwrap();
    assert!(!a4_ok.deduplicated);
    let a_seqs: Vec<u64> = tag_store
        .pull(&tag_a, 0, 10)
        .unwrap()
        .items
        .into_iter()
        .map(|(seq, _)| seq)
        .collect();
    assert_eq!(a_seqs, vec![a_items[1].2, a_items[2].2, a4_ok.seq]);

    // 2b. `tag_bytes` cap (2 x 64 KiB == 128 KiB, item_count 2 < 3).
    let tag_b = [0xb2u8; 32];
    let b0 = vec![0x10u8; SF_BUCKETS[2]]; // 64 KiB
    let b0_sha: [u8; 32] = Sha256::digest(&b0).into();
    let r_b0 = tag_store.put(&tag_b, &b0_sha, &b0, t0, || true).unwrap();
    let b1 = vec![0x20u8; SF_BUCKETS[2]]; // 64 KiB
    let b1_sha: [u8; 32] = Sha256::digest(&b1).into();
    let r_b1 = tag_store.put(&tag_b, &b1_sha, &b1, t0 + 60_000, || true).unwrap();

    let b2 = vec![0x30u8; SF_BUCKETS[0]]; // 4 KiB pushes over 128 KiB
    let b2_sha: [u8; 32] = Sha256::digest(&b2).into();
    assert!(matches!(
        tag_store.put(&tag_b, &b2_sha, &b2, t0 + 120_000, || true),
        Err(PutError::StorageFull { .. })
    ));
    let b_before: Vec<u64> = tag_store
        .pull(&tag_b, 0, 10)
        .unwrap()
        .items
        .into_iter()
        .map(|(seq, _)| seq)
        .collect();
    assert_eq!(b_before, vec![r_b0.seq, r_b1.seq]);

    // Once b0 expires (while b1 is still live), b2 expires b0 only and succeeds.
    let r_b2 = tag_store.put(&tag_b, &b2_sha, &b2, t_one_expired, || true).unwrap();
    let b_after: Vec<u64> = tag_store
        .pull(&tag_b, 0, 10)
        .unwrap()
        .items
        .into_iter()
        .map(|(seq, _)| seq)
        .collect();
    assert_eq!(b_after, vec![r_b1.seq, r_b2.seq]);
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
fn min_free_floor_returns_507_without_evicting_or_consuming_new_tag_and_open_checks_capacity() {
    use std::sync::atomic::AtomicUsize;

    let dir = tempfile::tempdir().unwrap();
    let (fs_free, fs_total) = lmk_serve::carrier::fs_space(dir.path()).unwrap();

    // Startup fails closed when sf_disk exceeds partition capacity.
    assert!(
        MailboxStore::open(
            Some(dir.path().to_path_buf()),
            StoreConfig {
                sf_disk: fs_total.saturating_add(1 << 20),
                sf_min_free: Some(0),
                ..StoreConfig::default()
            },
        )
        .is_err()
    );

    // Seed an unexpired item, then reopen with min_free > fs_free (while sf_disk <= fs_total - min_free if headroom exists,
    // or with sf_min_free = fs_free + 1 MiB when fs_total > fs_free + 65 MiB).
    let seed_tag = [1u8; 32];
    let seed_wire = vec![1u8; SF_BUCKETS[0]];
    let seed_sha: [u8; 32] = Sha256::digest(&seed_wire).into();
    let store = MailboxStore::open(
        Some(dir.path().to_path_buf()),
        StoreConfig {
            sf_disk: 16 << 20,
            sf_min_free: Some(0),
            ..StoreConfig::default()
        },
    )
    .unwrap();
    store.put(&seed_tag, &seed_sha, &seed_wire, 1_000_000, || true).unwrap();
    drop(store);

    if fs_total > fs_free.saturating_add(32 << 20) {
        let min_free = fs_free.saturating_add(16 << 20);
        let store = MailboxStore::open(
            Some(dir.path().to_path_buf()),
            StoreConfig {
                sf_disk: 16 << 20,
                sf_min_free: Some(min_free),
                ..StoreConfig::default()
            },
        )
        .unwrap();
        let new_tag_calls = AtomicUsize::new(0);
        let wire = vec![2u8; SF_BUCKETS[0]];
        let sha: [u8; 32] = Sha256::digest(&wire).into();
        let err = store
            .put(&[2u8; 32], &sha, &wire, 2_000_000, || {
                new_tag_calls.fetch_add(1, Ordering::Relaxed);
                true
            })
            .unwrap_err();
        assert!(matches!(err, PutError::StorageFull { scope: FullScope::Disk }));
        assert_eq!(new_tag_calls.load(Ordering::Relaxed), 0);
        // Existing row stays intact and idempotent dedup still succeeds.
        assert_eq!(store.pull(&seed_tag, 0, 10).unwrap().items.len(), 1);
        assert!(store.put(&seed_tag, &seed_sha, &seed_wire, 2_000_000, || true).unwrap().deduplicated);
    }

    // ram_only clamps untouched default sf_disk to 512 MiB.
    let ram_store = MailboxStore::open(
        None,
        StoreConfig { ram_only: true, ..StoreConfig::default() },
    )
    .unwrap();
    assert_eq!(ram_store.config().sf_disk, SF_RAM_DISK_DEFAULT);
    assert_eq!(CarrierPolicy::ram_only_default().disk, SF_RAM_DISK_DEFAULT);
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

/// Per-source live-byte cap (IPv4 `/32` and IPv6 `/48`) stops one source with `507` (preserving
/// unexpired rows and not consuming `allow_new_tag`), allows dedup and other sources, recovers
/// cleanly after TTL expiry, and cleans up empty `source_meta` rows.
#[test]
fn per_source_live_byte_cap_returns_507_and_recovers_after_ttl() {
    use std::net::IpAddr;
    use std::sync::atomic::AtomicUsize;

    let dir = tempfile::tempdir().unwrap();
    let cfg = StoreConfig {
        sf_disk: 16 << 20,
        sf_min_free: Some(0),
        sf_ttl: Duration::from_secs(3_600),
        max_source_bytes: Some(2 << 20), // 2 MiB live cap per source
        ..StoreConfig::default()
    };
    let store = MailboxStore::open(Some(dir.path().to_path_buf()), cfg).unwrap();

    // IPv4 == IPv4-mapped IPv6; IPv6 distinct /64s in same /48 share one key; distinct /48 differs.
    let src_a = store.source_key_for_ip("192.0.2.10".parse::<IpAddr>().unwrap());
    assert_eq!(src_a, store.source_key_for_ip("::ffff:192.0.2.10".parse::<IpAddr>().unwrap()));
    let src_v6_1 = store.source_key_for_ip("2001:db8:1:2::1".parse::<IpAddr>().unwrap());
    let src_v6_same48 = store.source_key_for_ip("2001:db8:1:99::99".parse::<IpAddr>().unwrap());
    let src_v6_other48 = store.source_key_for_ip("2001:db8:2:1::1".parse::<IpAddr>().unwrap());
    assert_eq!(src_v6_1, src_v6_same48);
    assert_ne!(src_v6_1, src_v6_other48);
    assert_ne!(src_a, src_v6_1);

    let t0 = 10_000_000u64;
    let tag1 = [0x11u8; 32];
    let w1 = vec![0x11u8; SF_BUCKETS[4]]; // 1 MiB
    let s1: [u8; 32] = Sha256::digest(&w1).into();
    let r1 = store.put_for_source(Some(&src_a), &tag1, &s1, &w1, t0, || true).unwrap();

    let tag2 = [0x12u8; 32];
    let w2 = vec![0x12u8; SF_BUCKETS[4]];
    let s2: [u8; 32] = Sha256::digest(&w2).into();
    store.put_for_source(Some(&src_a), &tag2, &s2, &w2, t0 + 60_000, || true).unwrap();
    assert_eq!(store.source_live_bytes(&src_a).unwrap(), 2 << 20);

    let tag3 = [0x13u8; 32];
    let w3 = vec![0x13u8; SF_BUCKETS[4]];
    let s3: [u8; 32] = Sha256::digest(&w3).into();
    let new_tag_calls = AtomicUsize::new(0);
    let err = store
        .put_for_source(Some(&src_a), &tag3, &s3, &w3, t0 + 120_000, || {
            new_tag_calls.fetch_add(1, Ordering::Relaxed);
            true
        })
        .unwrap_err();
    assert!(matches!(err, PutError::StorageFull { scope: FullScope::Source }));
    assert_eq!(new_tag_calls.load(Ordering::Relaxed), 0);

    // Idempotent dedup from source A still succeeds at cap; distinct source succeeds.
    let dedup = store
        .put_for_source(Some(&src_a), &tag1, &s1, &w1, t0 + 120_000, || panic!("no new tag"))
        .unwrap();
    assert!(dedup.deduplicated && dedup.seq == r1.seq);

    let tag_b = [0xb1u8; 32];
    let wb = vec![0xb1u8; SF_BUCKETS[4]];
    let sb: [u8; 32] = Sha256::digest(&wb).into();
    store.put_for_source(Some(&src_v6_1), &tag_b, &sb, &wb, t0 + 30 * 60_000, || true).unwrap();

    // After tag2 expires past TTL (while tag1 was renewed), source A recovers cleanly.
    let t_recover = t0 + 3_600 * 1_000 + 70_000;
    let r3 = store
        .put_for_source(Some(&src_a), &tag3, &s3, &w3, t_recover, || {
            new_tag_calls.fetch_add(1, Ordering::Relaxed);
            true
        })
        .unwrap();
    assert!(r3.is_new_tag && new_tag_calls.load(Ordering::Relaxed) == 1);
    assert!(store.pull(&tag2, 0, 10).unwrap().items.is_empty());
    assert_eq!(store.pull(&tag1, 0, 10).unwrap().items.len(), 1);

    // Once all items expire via maintain(), `source_meta` rows are deleted cleanly.
    let m = store.maintain(t_recover + 2 * 3_600 * 1_000).unwrap();
    assert_eq!(m.expired_rows, 3);
    assert_eq!(store.source_live_bytes(&src_a).unwrap(), 0);
    let db_path = store.db_path().unwrap().to_path_buf();
    drop(store);
    let conn = Connection::open(&db_path).unwrap();
    let remaining: i64 = conn.query_row("SELECT COUNT(*) FROM source_meta", [], |r| r.get(0)).unwrap();
    assert_eq!(remaining, 0);
}

/// Source attribution uses a persistent 32-byte secret in `<carrier_state>/source.key`
/// (mode `0600` on Unix) strictly outside `carrier.db`, never public `store_epoch`.
#[test]
fn source_key_hmac_secret_persists_outside_carrier_db_and_diverges_from_store_epoch() {
    use std::net::IpAddr;

    let dir = tempfile::tempdir().unwrap();
    let cfg = StoreConfig { sf_disk: 16 << 20, sf_min_free: Some(0), ..StoreConfig::default() };
    let store = MailboxStore::open(Some(dir.path().to_path_buf()), cfg.clone()).unwrap();
    let key_path = store.source_key_path().expect("disk store has source.key");
    let secret = std::fs::read(&key_path).unwrap();
    assert_eq!(secret.len(), 32);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    let ip_v4: IpAddr = "203.0.113.7".parse().unwrap();
    let ip_v6: IpAddr = "2001:db8:feed:1::42".parse().unwrap();
    let k_v4 = store.source_key_for_ip(ip_v4);
    let k_v6 = store.source_key_for_ip(ip_v6);
    let epoch = store.store_epoch();
    let legacy_v4: [u8; 32] = Sha256::new()
        .chain_update(b"letmeknow sf source v1\0")
        .chain_update(epoch)
        .chain_update([4u8, 203, 0, 113, 7])
        .finalize()
        .into();
    assert_ne!(k_v4, legacy_v4);

    let w = vec![0x44u8; SF_BUCKETS[0]];
    let s: [u8; 32] = Sha256::digest(&w).into();
    store.put_for_source(Some(&k_v6), &[0x44u8; 32], &s, &w, 10_000, || true).unwrap();
    store.checkpoint().unwrap();
    let db_path = store.db_path().unwrap().to_path_buf();
    drop(store);

    let db_bytes = std::fs::read(&db_path).unwrap();
    assert!(!db_bytes.windows(secret.len()).any(|win| win == secret.as_slice()));

    let reopened = MailboxStore::open(Some(dir.path().to_path_buf()), cfg).unwrap();
    assert_eq!((reopened.source_key_for_ip(ip_v4), reopened.source_key_for_ip(ip_v6)), (k_v4, k_v6));

    let ram1 = MailboxStore::open(None, StoreConfig { ram_only: true, ..StoreConfig::default() }).unwrap();
    let ram2 = MailboxStore::open(None, StoreConfig { ram_only: true, ..StoreConfig::default() }).unwrap();
    assert!(ram1.source_key_path().is_none());
    assert_ne!(ram1.source_key_for_ip(ip_v4), ram2.source_key_for_ip(ip_v4));
}
