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
            SQL_DEDUP, SQL_IDLE_TAGS, SQL_PULL_ITEMS, SQL_SOURCE_BYTES,
            SQL_SOURCE_GROUP_TTL_EXPIRE, SQL_SOURCE_TTL_EXPIRE, SQL_TAG_HEAD, SQL_TAG_TTL_EXPIRE,
            SQL_TTL_EXPIRE,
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
         INSERT INTO items (tag, sha256, size, created_at, wire, source_key, source_group_key)
         SELECT CAST(printf('%032d', i) AS BLOB), CAST(printf('s%031d', i) AS BLOB),
                4096, 100000 + i, zeroblob(64), CAST(printf('k%031d', i) AS BLOB),
                CAST(printf('g%031d', i) AS BLOB)
         FROM n;
         COMMIT;"
    ))
    .unwrap();

    // Insert one hot target tag, hot source, hot group, and one idle tag matching every boundary query.
    let hot_tag = vec![0x77u8; 32];
    let hot_sha = vec![0x88u8; 32];
    let hot_src = vec![0x66u8; 32];
    let hot_grp = vec![0x55u8; 32];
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
        "INSERT INTO source_meta (source_key, total_bytes) VALUES (?1, 4096)",
        [&hot_grp],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO items (tag, sha256, size, created_at, wire, source_key, source_group_key) VALUES (?1, ?2, 4096, 10, zeroblob(64), ?3, ?4)",
        params![hot_tag, hot_sha, hot_src, hot_grp],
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
            "source_group_ttl_expire",
            SQL_SOURCE_GROUP_TTL_EXPIRE,
            vec![
                Value::Blob(hot_grp.clone()),
                Value::Integer(50),
                Value::Integer(1024),
            ],
            "items_source_group_created_at",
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
fn under_soft_floor_returns_507_without_evicting_unexpired_rows() {
    use std::sync::atomic::AtomicUsize;

    let dir = tempfile::tempdir().unwrap();
    // Seed 16 small unexpired tags (256 KiB each = 4 MiB total).
    let seed_cfg = StoreConfig {
        sf_disk: 64 << 20,
        sf_min_free: Some(0),
        ..StoreConfig::default()
    };
    let store = MailboxStore::open(Some(dir.path().to_path_buf()), seed_cfg).unwrap();
    let mut first_sha = [0u8; 32];
    let mut first_wire = Vec::new();
    for i in 0u8..16 {
        let tag = [i + 1; 32];
        let mut wire = vec![i; SF_BUCKETS[3]]; // 256 KiB
        wire[0] = i;
        let sha: [u8; 32] = Sha256::digest(&wire).into();
        if i == 0 {
            first_sha = sha;
            first_wire = wire.clone();
        }
        store
            .put(&tag, &sha, &wire, 1_000_000 + u64::from(i) * 10, || true)
            .unwrap();
    }
    let seeded_bytes = store.logical_bytes();
    assert_eq!(seeded_bytes, 16 * (SF_BUCKETS[3] as u64));
    drop(store);

    // Reopen with a deterministic space_probe simulating 10 GiB total, 1022 MiB free,
    // soft_floor = 1024 MiB (hard_floor = 512 MiB < 1022 MiB free):
    // with 0 TTL-expired rows, PUT MUST return StorageFull (507) without evicting unexpired rows
    // or consuming `allow_new_tag`.
    let soft_over = 2u64 << 20;
    let soft_floor = 1u64 << 30;
    let sim_free = soft_floor - soft_over;
    let sim_total = 10u64 << 30;

    let under_soft_cfg = StoreConfig {
        sf_disk: 64 << 20,
        sf_min_free: Some(soft_floor),
        space_probe: Some(Arc::new(move || Ok((sim_free, sim_total)))),
        ..StoreConfig::default()
    };
    let store = MailboxStore::open(Some(dir.path().to_path_buf()), under_soft_cfg).unwrap();
    let incoming_tag = [0xfeu8; 32];
    let incoming_wire = vec![0xfe; SF_BUCKETS[3]]; // 256 KiB
    let incoming_sha: [u8; 32] = Sha256::digest(&incoming_wire).into();
    let new_tag_calls = AtomicUsize::new(0);
    let err = store
        .put(&incoming_tag, &incoming_sha, &incoming_wire, 2_000_000, || {
            new_tag_calls.fetch_add(1, Ordering::Relaxed);
            true
        })
        .unwrap_err();
    assert!(matches!(err, PutError::StorageFull { .. }), "expected StorageFull, got {err:?}");
    assert_eq!(new_tag_calls.load(Ordering::Relaxed), 0);

    // All 16 seeded unexpired tags remain 100% intact.
    assert_eq!(store.logical_bytes(), seeded_bytes);
    for i in 0u8..16 {
        let tag = [i + 1; 32];
        assert_eq!(store.pull(&tag, 0, 10).unwrap().items.len(), 1);
    }

    // Idempotent dedup of an existing unexpired row still succeeds.
    let dedup = store
        .put(&[1u8; 32], &first_sha, &first_wire, 2_000_000, || true)
        .unwrap();
    assert!(dedup.deduplicated);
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
    // New PUT MUST return 507 (StorageFull) WITHOUT wiping any live rows, AND a live dedup
    // re-upload that needs `created_at` renewal MUST also return 507 instead of acknowledging an
    // unrenewed row (Astra M6)!
    simulated_free.store(400 << 20, Ordering::Relaxed);
    let b3 = vec![0x35u8; SF_BUCKETS[0]];
    let s3: [u8; 32] = Sha256::digest(&b3).into();
    assert!(matches!(
        store.put(&probe_tag, &s3, &b3, t2 + 20, || true),
        Err(PutError::StorageFull { .. })
    ));
    assert!(matches!(
        store.put(&probe_tag, &s2, &b2, t2 + 30 * 60_000, || true),
        Err(PutError::StorageFull { .. })
    ));
    assert_eq!(
        store.pull(&live_tag, 0, 10).unwrap().items.len(),
        4,
        "unrecoverable hard-floor 507 must NOT wipe carrier.db"
    );

    // Verify `b2`'s `created_at` was NOT bumped during hard-floor dedup refusal (it expires at
    // t2 + 65m, not t2 + 95m) and that urgent maintenance vacuums even small (< 512 page) freelists.
    simulated_free.store(5 << 30, Ordering::Relaxed);
    let m_small = store.maintain_urgent(t2 + 65 * 60_000, true).unwrap();
    assert!(m_small.expired_rows >= 2, "b1/b2 should expire without hard-floor refresh");
    assert!(m_small.vacuumed, "urgent maintain must vacuum whenever freelist > 0");
    let _ = r2;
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
        assert!(matches!(err, PutError::StorageFull { .. }), "expected StorageFull, got {err:?}");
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

/// Opus H2: Per-source live-byte cap stops one source with `507` (preserving all unexpired rows and
/// not consuming `allow_new_tag`), allows dedup and other sources, recovers cleanly after TTL
/// expiry, cleans up empty `source_meta` rows, and migrates legacy `0.27` `carrier.db` in place.
#[test]
fn per_source_live_byte_cap_returns_507_recovers_after_ttl_and_migrates_legacy_db() {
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

    // Verify source key normalization (IPv4 == IPv4-mapped IPv6, IPv6 same /64 matches, distinct /64 differs).
    let src_a = store.source_key_for_ip("192.0.2.10".parse::<IpAddr>().unwrap());
    let src_a_mapped = store.source_key_for_ip("::ffff:192.0.2.10".parse::<IpAddr>().unwrap());
    assert_eq!(src_a, src_a_mapped);
    let src_v6_1 = store.source_key_for_ip("2001:db8:1:2::1".parse::<IpAddr>().unwrap());
    let src_v6_2 = store.source_key_for_ip("2001:db8:1:2::99".parse::<IpAddr>().unwrap());
    let src_v6_other = store.source_key_for_ip("2001:db8:1:3::1".parse::<IpAddr>().unwrap());
    assert_eq!(src_v6_1, src_v6_2);
    assert_ne!(src_v6_1, src_v6_other);
    assert_ne!(src_a, src_v6_1);

    let t0 = 10_000_000u64;
    let tag1 = [0x11u8; 32];
    let w1 = vec![0x11u8; SF_BUCKETS[4]]; // 1 MiB
    let s1: [u8; 32] = Sha256::digest(&w1).into();
    let r1 = store
        .put_for_source(Some(&src_a), &tag1, &s1, &w1, t0, || true)
        .unwrap();

    let tag2 = [0x12u8; 32];
    let w2 = vec![0x12u8; SF_BUCKETS[4]]; // 1 MiB (source A now at 2 MiB == cap)
    let s2: [u8; 32] = Sha256::digest(&w2).into();
    store
        .put_for_source(Some(&src_a), &tag2, &s2, &w2, t0 + 60_000, || true)
        .unwrap();
    assert_eq!(store.source_live_bytes(&src_a).unwrap(), 2 << 20);

    // 3rd MiB from source A on a brand-new tag returns StorageFull without calling `allow_new_tag`.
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
    assert!(matches!(err, PutError::StorageFull { .. }), "{err:?}");
    assert_eq!(new_tag_calls.load(Ordering::Relaxed), 0);
    assert_eq!(store.source_live_bytes(&src_a).unwrap(), 2 << 20);

    // Idempotent dedup from source A still succeeds at cap (preserving original seq).
    let dedup = store
        .put_for_source(Some(&src_a), &tag1, &s1, &w1, t0 + 120_000, || {
            panic!("dedup must not call allow_new_tag")
        })
        .unwrap();
    assert!(dedup.deduplicated);
    assert_eq!(dedup.seq, r1.seq);

    // Distinct source B succeeds cleanly while source A is capped.
    let tag_b = [0xb1u8; 32];
    let wb = vec![0xb1u8; SF_BUCKETS[4]];
    let sb: [u8; 32] = Sha256::digest(&wb).into();
    store
        .put_for_source(Some(&src_v6_1), &tag_b, &sb, &wb, t0 + 30 * 60_000, || true)
        .unwrap();
    assert_eq!(store.source_live_bytes(&src_v6_1).unwrap(), 1 << 20);

    // At t0 + 61m + 10s, tag2 (created at t0 + 1m) is TTL-expired while tag1 (renewed at t0 + 2m)
    // and tag_b (created at t0 + 30m) are still live. Source A's PUT expires tag2 only and succeeds!
    let t_recover = t0 + 3_600 * 1_000 + 70_000;
    let r3 = store
        .put_for_source(Some(&src_a), &tag3, &s3, &w3, t_recover, || {
            new_tag_calls.fetch_add(1, Ordering::Relaxed);
            true
        })
        .unwrap();
    assert!(r3.is_new_tag);
    assert_eq!(new_tag_calls.load(Ordering::Relaxed), 1);
    assert_eq!(store.source_live_bytes(&src_a).unwrap(), 2 << 20);
    assert!(store.pull(&tag2, 0, 10).unwrap().items.is_empty());
    assert_eq!(store.pull(&tag1, 0, 10).unwrap().items.len(), 1);
    assert_eq!(store.pull(&tag_b, 0, 10).unwrap().items.len(), 1);

    // Once all items expire via maintain(), `source_meta` rows are deleted cleanly.
    let m = store.maintain(t_recover + 2 * 3_600 * 1_000).unwrap();
    assert_eq!(m.expired_rows, 3);
    assert_eq!(store.source_live_bytes(&src_a).unwrap(), 0);
    assert_eq!(store.source_live_bytes(&src_v6_1).unwrap(), 0);
    let db_path = store.db_path().unwrap().to_path_buf();
    drop(store);
    let conn = Connection::open(&db_path).unwrap();
    let remaining_sources: i64 = conn
        .query_row("SELECT COUNT(*) FROM source_meta", [], |r| r.get(0))
        .unwrap();
    assert_eq!(remaining_sources, 0);

    // Legacy 0.27 carrier.db migration: DB without `source_key` column or `source_meta` table
    // upgrades in place cleanly and preserves existing rows.
    let legacy_dir = tempfile::tempdir().unwrap();
    let legacy_db = legacy_dir.path().join("carrier.db");
    {
        let conn = Connection::open(&legacy_db).unwrap();
        conn.execute_batch(
            "PRAGMA page_size = 8192;
             PRAGMA auto_vacuum = INCREMENTAL;
             PRAGMA journal_mode = WAL;
             CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK (id = 1), format INTEGER NOT NULL, store_epoch BLOB NOT NULL CHECK (length(store_epoch) = 8));
             CREATE TABLE tag_meta (tag BLOB PRIMARY KEY CHECK (length(tag) = 32), head_seq INTEGER NOT NULL DEFAULT 0, item_count INTEGER NOT NULL DEFAULT 0, total_bytes INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL) WITHOUT ROWID;
             CREATE TABLE items (id INTEGER PRIMARY KEY AUTOINCREMENT, tag BLOB NOT NULL CHECK (length(tag) = 32), sha256 BLOB NOT NULL CHECK (length(sha256) = 32), size INTEGER NOT NULL, created_at INTEGER NOT NULL, wire BLOB NOT NULL);
             CREATE UNIQUE INDEX items_tag_sha256 ON items (tag, sha256);
             CREATE INDEX items_tag_id ON items (tag, id);
             CREATE INDEX items_tag_created_at ON items (tag, created_at);
             CREATE INDEX items_created_at ON items (created_at);",
        )
        .unwrap();
        let legacy_tag = [0x55u8; 32];
        let legacy_wire = vec![0x55u8; SF_BUCKETS[0]];
        let legacy_sha: [u8; 32] = Sha256::digest(&legacy_wire).into();
        conn.execute(
            "INSERT INTO meta (id, format, store_epoch) VALUES (1, 1, ?1)",
            [[1u8; 8].as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO items (tag, sha256, size, created_at, wire) VALUES (?1, ?2, ?3, 1000, ?4)",
            params![legacy_tag.as_slice(), legacy_sha.as_slice(), legacy_wire.len() as i64, legacy_wire],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO tag_meta (tag, head_seq, item_count, total_bytes, updated_at) VALUES (?1, 1, 1, ?2, 1000)",
            params![legacy_tag.as_slice(), SF_BUCKETS[0] as i64],
        )
        .unwrap();
    }
    let migrated = MailboxStore::open(
        Some(legacy_dir.path().to_path_buf()),
        StoreConfig {
            sf_disk: 16 << 20,
            sf_min_free: Some(0),
            max_source_bytes: Some(SF_BUCKETS[0] as u64),
            ..StoreConfig::default()
        },
    )
    .unwrap();
    assert_eq!(migrated.pull(&[0x55u8; 32], 0, 10).unwrap().items.len(), 1);
    let src = migrated.source_key_for_id(b"post-migration-src");
    let t_new = [0x56u8; 32];
    let w_new = vec![0x56u8; SF_BUCKETS[0]];
    let s_new: [u8; 32] = Sha256::digest(&w_new).into();
    migrated
        .put_for_source(Some(&src), &t_new, &s_new, &w_new, 2_000, || true)
        .unwrap();
    assert_eq!(migrated.source_live_bytes(&src).unwrap(), SF_BUCKETS[0] as u64);
    let t_over = [0x57u8; 32];
    let w_over = vec![0x57u8; SF_BUCKETS[0]];
    let s_over: [u8; 32] = Sha256::digest(&w_over).into();
    assert!(matches!(
        migrated.put_for_source(Some(&src), &t_over, &s_over, &w_over, 3_000, || true),
        Err(PutError::StorageFull { .. })
    ));
}

/// Astra M6: Duplicate PUT durably renews `created_at` preserving `seq`, and returns retryable
/// `StorageFull` (`507`) whenever hard free-space floor or free-space probe failure prevents
/// committing renewal.
#[test]
fn duplicate_put_renews_ttl_durably_and_fails_with_507_when_uncommittable() {
    use std::sync::atomic::AtomicU64;

    let dir = tempfile::tempdir().unwrap();
    let probe_mode = Arc::new(AtomicU64::new(5 << 30)); // u64::MAX => simulate statvfs error
    let mode_clone = probe_mode.clone();
    let cfg = StoreConfig {
        sf_disk: 16 << 20,
        sf_min_free: Some(1 << 30), // soft = 1 GiB, hard = 512 MiB
        sf_ttl: Duration::from_secs(3_600),
        space_probe: Some(Arc::new(move || {
            let v = mode_clone.load(Ordering::Relaxed);
            if v == u64::MAX {
                anyhow::bail!("simulated statvfs failure");
            }
            Ok((v, 10 << 30))
        })),
        ..StoreConfig::default()
    };
    let store = MailboxStore::open(Some(dir.path().to_path_buf()), cfg).unwrap();

    let tag = [0x9au8; 32];
    let wire = vec![0x9au8; SF_BUCKETS[0]];
    let sha: [u8; 32] = Sha256::digest(&wire).into();
    let t0 = 10_000_000u64;
    let first = store.put(&tag, &sha, &wire, t0, || true).unwrap();
    assert!(!first.deduplicated);

    // 1. Under hard floor (400 MiB < 512 MiB), dedup with `created_at < now_ms` returns 507.
    probe_mode.store(400 << 20, Ordering::Relaxed);
    assert!(matches!(
        store.put(&tag, &sha, &wire, t0 + 30 * 60_000, || true),
        Err(PutError::StorageFull { .. })
    ));

    // 2. When space probe fails, dedup with `created_at < now_ms` ALSO returns 507.
    probe_mode.store(u64::MAX, Ordering::Relaxed);
    assert!(matches!(
        store.put(&tag, &sha, &wire, t0 + 35 * 60_000, || true),
        Err(PutError::StorageFull { .. })
    ));

    // 3. Under soft floor but ABOVE hard floor (800 MiB), dedup durably renews `created_at` and
    //    preserves `seq`!
    probe_mode.store(800 << 20, Ordering::Relaxed);
    let t_renewed = t0 + 50 * 60_000;
    let renewed = store.put(&tag, &sha, &wire, t_renewed, || true).unwrap();
    assert!(renewed.deduplicated);
    assert_eq!(renewed.seq, first.seq);

    // Reopen to prove the renewed `created_at` is durable on disk and survives past t0 + 65m!
    probe_mode.store(5 << 30, Ordering::Relaxed);
    let db_path = store.db_path().unwrap().to_path_buf();
    let m = store.maintain(t0 + 65 * 60_000).unwrap();
    assert_eq!(m.expired_rows, 0, "renewed item must survive past original TTL");
    assert_eq!(store.pull(&tag, 0, 10).unwrap().items.len(), 1);
    drop(store);
    let conn = Connection::open(&db_path).unwrap();
    let stored_ts: i64 = conn
        .query_row("SELECT created_at FROM items WHERE id = ?1", [first.seq as i64], |r| r.get(0))
        .unwrap();
    assert_eq!(stored_ts as u64, t_renewed);
}

/// Neon L2: When soft-floor TTL expiry deletes rows yet PUT still returns `507 StorageFull`,
/// `PutError::StorageFull { trigger_maintain: true }` wakes `CarrierService`'s `maintain_notify`
/// immediately so `incremental_vacuum` reclaims freed pages without waiting for the periodic tick.
#[tokio::test(flavor = "multi_thread")]
async fn soft_floor_ttl_expiry_with_507_triggers_maintain_notify_immediately() {
    use std::sync::atomic::AtomicU64;

    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let (cert_cfg, cert) = self_signed_cert(dir.path());

    let sim_free = Arc::new(AtomicU64::new(5 << 30));
    let probe_free = sim_free.clone();
    let probe: lmk_serve::carrier::SpaceProbe =
        Arc::new(move || Ok((probe_free.load(Ordering::Relaxed), 10 << 30)));

    // Pre-seed 1 MiB of soon-to-be-expired rows (1h+ old) + 1 MiB of live rows directly in carrier.db.
    let now_ms = lmk_proto::clock::now();
    let old_ts = now_ms.saturating_sub(2 * 3_600 * 1_000);
    {
        let seed_cfg = StoreConfig {
            sf_disk: 64 << 20,
            sf_min_free: Some(1 << 30),
            sf_ttl: Duration::from_secs(3_600),
            space_probe: Some(probe.clone()),
            ..StoreConfig::default()
        };
        let store = MailboxStore::open(Some(state.clone()), seed_cfg).unwrap();
        let old_tag = [0x71u8; 32];
        let old_wire = vec![0x71u8; SF_BUCKETS[4]]; // 1 MiB expired
        let old_sha: [u8; 32] = Sha256::digest(&old_wire).into();
        store.put(&old_tag, &old_sha, &old_wire, old_ts, || true).unwrap();

        let live_tag = [0x72u8; 32];
        let live_wire = vec![0x72u8; SF_BUCKETS[4]]; // 1 MiB live
        let live_sha: [u8; 32] = Sha256::digest(&live_wire).into();
        store.put(&live_tag, &live_sha, &live_wire, now_ms, || true).unwrap();
    }

    // Drop free space to 1018 MiB (6 MiB below 1 GiB soft floor, well above 512 MiB hard floor):
    // expiring the 1 MiB old row leaves effective_free = 1019 MiB < 1024 MiB -> PUT still returns 507,
    // AND sets `trigger_maintain: true`!
    sim_free.store(1018 << 20, Ordering::Relaxed);

    // 1. Verify store-level `PutError::StorageFull { trigger_maintain: true }` directly on a copy?
    //    Here we test live `CarrierService` with `maintain_interval = 1 hour` so ONLY `maintain_notify`
    //    can wake background maintenance!
    let mut config = ServeConfig::new("localhost", &state);
    config.https_port = free_port();
    config.http_port = None;
    config.certificate = cert_cfg;
    config.membership = None;
    config.carrier = Some(CarrierPolicy {
        disk: 64 << 20,
        min_free: Some(1 << 30),
        ttl: Duration::from_secs(3_600),
        maintain_interval: Duration::from_secs(3_600),
        space_probe: Some(probe),
        ..CarrierPolicy::default()
    });
    let https = config.https_port;
    let server = tokio::spawn(serve(config));
    wait_for_https(https).await;

    let client = h2_client(&cert);
    let keys = CarrierKeys::from_ikm(&[0x73; 32]);
    let wire = seal_v1(
        &keys.tag,
        &keys.outer_aead_key,
        &keys.nonce_key,
        SF_KIND_HELD_INLINE,
        b"trigger-maintain-on-507",
    )
    .unwrap();
    let sig = sign_put(&keys.write_sk, &keys.tag, &wire);
    let resp = client
        .post(format!("https://localhost:{https}/sf/1/put"))
        .header(HEADER_TAG, hex::encode(keys.tag))
        .header(HEADER_PK, hex::encode(keys.write_pk))
        .header(HEADER_SIG, hex::encode(sig))
        .body(wire)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 507);

    // Wait up to 3s for the woken urgent maintenance pass (1h periodic interval will NOT fire!) to
    // expire/vacuum the freed 1 MiB pages so `freelist_count == 0` and only the 1 live item remains.
    let db_path = state.join("carrier.db");
    let mut reclaimed = false;
    for _ in 0..60 {
        let conn = Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
        let items: i64 = conn
            .query_row("SELECT COUNT(*) FROM items", [], |r| r.get(0))
            .unwrap();
        let freelist: i64 = conn
            .query_row("PRAGMA freelist_count", [], |r| r.get(0))
            .unwrap();
        if items == 1 && freelist == 0 {
            reclaimed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        reclaimed,
        "maintain_notify must immediately vacuum freed pages after TTL-expiry + 507"
    );

    server.abort();
}

/// Opus N1: Hierarchical IPv6 `/64` + `/48` live-byte cap blocks distinct `/64`s within the same
/// `/48` from exceeding `max_source_bytes` in aggregate, keeps unrelated `/48`s unaffected, expires
/// across the `/48` via `items_source_group_created_at` updating both `/64` and `/48` atomically,
/// and migrates DBs that have `source_key` but lack `source_group_key`.
#[test]
fn ipv6_slash_48_aggregate_cap_blocks_multiple_slash_64s_and_recovers_on_ttl_expiry() {
    use std::net::IpAddr;
    use std::sync::atomic::AtomicUsize;

    let dir = tempfile::tempdir().unwrap();
    let cfg = StoreConfig {
        sf_disk: 16 << 20,
        sf_min_free: Some(0),
        sf_ttl: Duration::from_secs(3_600),
        max_source_bytes: Some(2 << 20), // 2 MiB cap shared across /48 aggregate
        ..StoreConfig::default()
    };
    let store = MailboxStore::open(Some(dir.path().to_path_buf()), cfg).unwrap();

    // Verify hierarchical key structure: IPv4 has group == None, IPv6 shares /48 group across /64s.
    let v4 = store.source_keys_for_ip("198.51.100.1".parse::<IpAddr>().unwrap());
    let v4_mapped = store.source_keys_for_ip("::ffff:198.51.100.1".parse::<IpAddr>().unwrap());
    assert_eq!(v4, v4_mapped);
    assert!(v4.group.is_none());

    let s64_a = store.source_keys_for_ip("2001:db8:cafe:1::1".parse::<IpAddr>().unwrap());
    let s64_b = store.source_keys_for_ip("2001:db8:cafe:2::1".parse::<IpAddr>().unwrap());
    let s64_c = store.source_keys_for_ip("2001:db8:cafe:3::1".parse::<IpAddr>().unwrap());
    let other_48 = store.source_keys_for_ip("2001:db8:beef:1::1".parse::<IpAddr>().unwrap());
    assert_ne!(s64_a.primary, s64_b.primary);
    assert_ne!(s64_b.primary, s64_c.primary);
    assert_eq!(s64_a.group, s64_b.group);
    assert_eq!(s64_b.group, s64_c.group);
    let grp_cafe = s64_a.group.expect("native IPv6 must track /48 group");
    assert_ne!(grp_cafe, s64_a.primary);
    assert_ne!(Some(grp_cafe), other_48.group);

    let t0 = 10_000_000u64;
    let w1 = vec![0x21u8; SF_BUCKETS[4]]; // 1 MiB
    let s1: [u8; 32] = Sha256::digest(&w1).into();
    store
        .put_for_sources(Some(s64_a), &[0x21u8; 32], &s1, &w1, t0, || true)
        .unwrap();

    let w2 = vec![0x22u8; SF_BUCKETS[4]]; // 1 MiB
    let s2: [u8; 32] = Sha256::digest(&w2).into();
    store
        .put_for_sources(Some(s64_b), &[0x22u8; 32], &s2, &w2, t0 + 120_000, || true)
        .unwrap();

    assert_eq!(store.source_live_bytes(&s64_a.primary).unwrap(), 1 << 20);
    assert_eq!(store.source_live_bytes(&s64_b.primary).unwrap(), 1 << 20);
    assert_eq!(store.source_live_bytes(&grp_cafe).unwrap(), 2 << 20);

    // A 3rd /64 within the SAME /48 (with 0 bytes on its own /64) MUST be blocked by the /48 cap
    // with `FullScope::Source`, without consuming `allow_new_tag`.
    let w3 = vec![0x23u8; SF_BUCKETS[4]];
    let s3: [u8; 32] = Sha256::digest(&w3).into();
    let new_tag_calls = AtomicUsize::new(0);
    let err = store
        .put_for_sources(Some(s64_c), &[0x23u8; 32], &s3, &w3, t0 + 180_000, || {
            new_tag_calls.fetch_add(1, Ordering::Relaxed);
            true
        })
        .unwrap_err();
    assert!(
        matches!(err, PutError::StorageFull { scope: FullScope::Source, .. }),
        "expected FullScope::Source on /48 cap, got {err:?}"
    );
    assert_eq!(new_tag_calls.load(Ordering::Relaxed), 0);

    // An unrelated /48 succeeds cleanly.
    let w_other = vec![0x24u8; SF_BUCKETS[4]];
    let s_other: [u8; 32] = Sha256::digest(&w_other).into();
    store
        .put_for_sources(Some(other_48), &[0x24u8; 32], &s_other, &w_other, t0 + 180_000, || true)
        .unwrap();
    assert_eq!(store.source_live_bytes(&other_48.group.unwrap()).unwrap(), 1 << 20);

    // Once /64 #1's item expires past TTL (while /64 #2 is still live), /64 #3's PUT expires
    // /64 #1's row via `items_source_group_created_at`, decrements BOTH /64 #1 and /48, and succeeds.
    let t_recover = t0 + 3_600 * 1_000 + 30_000;
    store
        .put_for_sources(Some(s64_c), &[0x23u8; 32], &s3, &w3, t_recover, || true)
        .unwrap();
    assert_eq!(store.source_live_bytes(&s64_a.primary).unwrap(), 0);
    assert_eq!(store.source_live_bytes(&s64_b.primary).unwrap(), 1 << 20);
    assert_eq!(store.source_live_bytes(&s64_c.primary).unwrap(), 1 << 20);
    assert_eq!(store.source_live_bytes(&grp_cafe).unwrap(), 2 << 20);

    // After all rows expire via maintain(), every `source_meta` row (both /64 and /48) is removed.
    let m = store.maintain(t_recover + 2 * 3_600 * 1_000).unwrap();
    assert_eq!(m.expired_rows, 3);
    assert_eq!(store.source_live_bytes(&grp_cafe).unwrap(), 0);
    assert_eq!(store.source_live_bytes(&s64_b.primary).unwrap(), 0);
    assert_eq!(store.source_live_bytes(&s64_c.primary).unwrap(), 0);
    let db_path = store.db_path().unwrap().to_path_buf();
    drop(store);
    let conn = Connection::open(&db_path).unwrap();
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM source_meta", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);

    // Idempotent migration from an intermediate 0.28 DB having `source_key` but no `source_group_key`.
    let mid_dir = tempfile::tempdir().unwrap();
    let mid_db = mid_dir.path().join("carrier.db");
    {
        let conn = Connection::open(&mid_db).unwrap();
        conn.execute_batch(
            "PRAGMA page_size = 8192;
             PRAGMA auto_vacuum = INCREMENTAL;
             PRAGMA journal_mode = WAL;
             CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK (id = 1), format INTEGER NOT NULL, store_epoch BLOB NOT NULL CHECK (length(store_epoch) = 8));
             CREATE TABLE tag_meta (tag BLOB PRIMARY KEY CHECK (length(tag) = 32), head_seq INTEGER NOT NULL DEFAULT 0, item_count INTEGER NOT NULL DEFAULT 0, total_bytes INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL) WITHOUT ROWID;
             CREATE TABLE source_meta (source_key BLOB PRIMARY KEY CHECK (length(source_key) = 32), total_bytes INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
             CREATE TABLE items (id INTEGER PRIMARY KEY AUTOINCREMENT, tag BLOB NOT NULL CHECK (length(tag) = 32), sha256 BLOB NOT NULL CHECK (length(sha256) = 32), size INTEGER NOT NULL, created_at INTEGER NOT NULL, wire BLOB NOT NULL, source_key BLOB CHECK (source_key IS NULL OR length(source_key) = 32));
             CREATE UNIQUE INDEX items_tag_sha256 ON items (tag, sha256);
             CREATE INDEX items_tag_id ON items (tag, id);
             CREATE INDEX items_tag_created_at ON items (tag, created_at);
             CREATE INDEX items_created_at ON items (created_at);
             CREATE INDEX items_source_created_at ON items (source_key, created_at) WHERE source_key IS NOT NULL;",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO meta (id, format, store_epoch) VALUES (1, 1, ?1)",
            [[2u8; 8].as_slice()],
        )
        .unwrap();
    }
    let upgraded = MailboxStore::open(
        Some(mid_dir.path().to_path_buf()),
        StoreConfig {
            sf_disk: 16 << 20,
            sf_min_free: Some(0),
            max_source_bytes: Some(SF_BUCKETS[0] as u64),
            ..StoreConfig::default()
        },
    )
    .unwrap();
    let k_a = upgraded.source_keys_for_ip("2001:db8:abcd:1::1".parse::<IpAddr>().unwrap());
    let k_b = upgraded.source_keys_for_ip("2001:db8:abcd:2::1".parse::<IpAddr>().unwrap());
    let wa = vec![0x31u8; SF_BUCKETS[0]];
    let sa: [u8; 32] = Sha256::digest(&wa).into();
    upgraded
        .put_for_sources(Some(k_a), &[0x31u8; 32], &sa, &wa, 5_000, || true)
        .unwrap();
    let wb = vec![0x32u8; SF_BUCKETS[0]];
    let sb: [u8; 32] = Sha256::digest(&wb).into();
    assert!(matches!(
        upgraded.put_for_sources(Some(k_b), &[0x32u8; 32], &sb, &wb, 6_000, || true),
        Err(PutError::StorageFull { scope: FullScope::Source, .. })
    ));
}

/// Astra M6: Source attribution uses a persistent 32-byte secret in `<carrier_state>/source.key`
/// (mode `0600` on Unix) strictly outside `carrier.db`, never public `store_epoch`, so leaking
/// `carrier.db` does not allow offline IP brute-forcing; `ram_only` uses an ephemeral random key.
#[test]
fn source_key_hmac_secret_persists_outside_carrier_db_and_diverges_from_store_epoch() {
    use std::net::IpAddr;

    let dir = tempfile::tempdir().unwrap();
    let cfg = StoreConfig {
        sf_disk: 16 << 20,
        sf_min_free: Some(0),
        ..StoreConfig::default()
    };
    let store = MailboxStore::open(Some(dir.path().to_path_buf()), cfg.clone()).unwrap();
    let key_path = store.source_key_path().expect("disk store has source.key");
    assert_eq!(key_path, dir.path().join("source.key"));
    let secret = std::fs::read(&key_path).unwrap();
    assert_eq!(secret.len(), 32, "source.key must be 32 random bytes");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "source.key must be mode 0600, got {:o}", mode);
    }

    let ip_v4: IpAddr = "203.0.113.7".parse().unwrap();
    let ip_v6: IpAddr = "2001:db8:feed:1::42".parse().unwrap();
    let k_v4 = store.source_keys_for_ip(ip_v4);
    let k_v6 = store.source_keys_for_ip(ip_v6);
    let epoch = store.store_epoch();

    // Must NOT match the old public `SHA-256(DOMAIN || store_epoch || prefix)` derivation.
    let legacy_v4_old: [u8; 32] = Sha256::new()
        .chain_update(b"letmeknow sf source v1\0")
        .chain_update(epoch)
        .chain_update([4u8, 203, 0, 113, 7, 0, 0, 0, 0])
        .finalize()
        .into();
    let legacy_v4_short: [u8; 32] = Sha256::new()
        .chain_update(b"letmeknow sf source v1\0")
        .chain_update(epoch)
        .chain_update([4u8, 203, 0, 113, 7])
        .finalize()
        .into();
    assert_ne!(k_v4.primary, legacy_v4_old);
    assert_ne!(k_v4.primary, legacy_v4_short);

    let legacy_v6: [u8; 32] = Sha256::new()
        .chain_update(b"letmeknow sf source v1\0")
        .chain_update(epoch)
        .chain_update([6u8, 0x20, 0x01, 0x0d, 0xb8, 0xfe, 0xed, 0x00, 0x01])
        .finalize()
        .into();
    assert_ne!(k_v6.primary, legacy_v6);

    // Insert a row, checkpoint, and confirm `source.key` bytes never appear inside `carrier.db`.
    let w = vec![0x44u8; SF_BUCKETS[0]];
    let s: [u8; 32] = Sha256::digest(&w).into();
    store
        .put_for_sources(Some(k_v6), &[0x44u8; 32], &s, &w, 10_000, || true)
        .unwrap();
    store.checkpoint().unwrap();
    let db_path = store.db_path().unwrap().to_path_buf();
    drop(store);

    let db_bytes = std::fs::read(&db_path).unwrap();
    assert!(
        !db_bytes.windows(secret.len()).any(|win| win == secret.as_slice()),
        "source.key secret must NEVER be written into carrier.db"
    );

    // Reopen reuses the persistent `source.key` and yields identical source keys.
    let reopened = MailboxStore::open(Some(dir.path().to_path_buf()), cfg).unwrap();
    assert_eq!(reopened.source_keys_for_ip(ip_v4), k_v4);
    assert_eq!(reopened.source_keys_for_ip(ip_v6), k_v6);

    // `ram_only` creates no `source.key` file and uses fresh random ephemeral keys per instance.
    let ram1 = MailboxStore::open(
        None,
        StoreConfig {
            ram_only: true,
            ..StoreConfig::default()
        },
    )
    .unwrap();
    let ram2 = MailboxStore::open(
        None,
        StoreConfig {
            ram_only: true,
            ..StoreConfig::default()
        },
    )
    .unwrap();
    assert!(ram1.source_key_path().is_none());
    assert_ne!(ram1.source_keys_for_ip(ip_v4), ram2.source_keys_for_ip(ip_v4));
}
