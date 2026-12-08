//! Consolidated `lmk-membership` integration tests (client + service routes + ignored load bench).

use std::{
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use lmk_membership::{
    Expired, Frontier, InvalidProof, Refused, Unsupported, WrongDirectory,
    client::{Post, ServeClient, UNSUPPORTED_BACKOFF, answered},
    service::{Policy, Route, Service},
    store::{DAY_MS, Store},
};
use lmk_proto::{
    Bytes, clock,
    group::Service as Wire,
    head,
    membership::{
        self, Answer, Append, Appended, Expiry, Heads, Known, Moved, Page, Read, Refusal,
        expiry_message, refusal_message,
    },
};
use n0_future::boxed::BoxFuture;
use serde::de::DeserializeOwned;

const T0: u64 = 1_800_000_000_000;
/// Far enough ahead that every log is older than the retention.
const FAR: u64 = 10_000_000_000_000;

fn fixed() -> u64 {
    T0
}

fn fast_store(path: &std::path::Path) -> Store {
    #[cfg(debug_assertions)]
    {
        Store::initialize_fast_for_test(path).unwrap()
    }
    #[cfg(not(debug_assertions))]
    {
        Store::initialize(path).unwrap()
    }
}

struct Membership {
    _dir: tempfile::TempDir,
    service: Service,
    key: SigningKey,
}

impl Membership {
    fn new(policy: Policy) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = fast_store(&dir.path().join("state"));
        let key = SigningKey::from_bytes(&store.key().to_bytes());
        Self {
            _dir: dir,
            service: Service::new(store, policy),
            key,
        }
    }

    fn default_svc() -> Self {
        Self::new(Policy::default())
    }

    fn wire(&self, domain: &str) -> Wire {
        Wire::Serve {
            key: Bytes(self.key.verifying_key().to_bytes().to_vec()),
            domain: domain.into(),
            rest: Default::default(),
        }
    }

    fn post_in_process(&self) -> Post {
        let service = self.service.clone();
        Arc::new(move |_: String, route: &'static str, body: Vec<u8>| -> BoxFuture<anyhow::Result<Vec<u8>>> {
            let service = service.clone();
            Box::pin(async move {
                let route = Route::parse(route).unwrap();
                let admission = service
                    .admit(IpAddr::from([127, 0, 0, 1]), route, body.len())
                    .unwrap();
                service.post(route, &admission, &body).await
            })
        })
    }

    fn client(&self) -> ServeClient {
        ServeClient::for_service(self.post_in_process(), &self.wire("membership.example"), false)
            .unwrap()
    }

    async fn route_post<T: DeserializeOwned>(&self, route: Route, from: &str, body: &[u8]) -> Answer<T> {
        let admission = self
            .service
            .admit(from.parse().unwrap(), route, body.len())
            .unwrap();
        let answer = self.service.post(route, &admission, body).await.unwrap();
        serde_json::from_slice(&answer).unwrap()
    }

    async fn append_refusal(&self, from: &str, capability: u8, entries: &[Vec<u8>]) -> Option<Refusal> {
        let body = append_body(capability, entries);
        match self.route_post::<Appended>(Route::Append, from, &body).await {
            Answer::Ok(_) => None,
            Answer::Refused { refusal, .. } => Some(refusal),
            Answer::Expired { .. } => panic!("an append to a live log expired"),
        }
    }

    fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    fn signed_refusal(&self, refusal: Refusal, request: &[u8], sig: &Bytes) -> bool {
        Signature::from_slice(&sig.0)
            .is_ok_and(|sig| self.verifying_key().verify_strict(&refusal_message(refusal, request), &sig).is_ok())
    }

    fn signed_expiry(&self, log_ref: &[u8; 32], sig: &Bytes) -> bool {
        Signature::from_slice(&sig.0)
            .is_ok_and(|sig| self.verifying_key().verify_strict(&expiry_message(log_ref), &sig).is_ok())
    }
}

fn log(seed: u8) -> [u8; 32] {
    [seed; 32]
}

fn anchor(key: &SigningKey, capability: &[u8; 32]) -> Frontier {
    let service = key.verifying_key().to_bytes();
    Frontier::empty(service, head::reference(&service, capability))
}

fn append_body(capability: u8, entries: &[Vec<u8>]) -> Vec<u8> {
    let entries = entries.iter().map(|e| Bytes(e.clone())).collect();
    serde_json::to_vec(&Append {
        capability: [capability; 32],
        entries,
    })
    .unwrap()
}

fn one(entry: &[u8]) -> Vec<Vec<u8>> {
    vec![entry.to_vec()]
}

fn answering(reply: Vec<u8>) -> Post {
    Arc::new(move |_: String, _: &'static str, _: Vec<u8>| -> BoxFuture<anyhow::Result<Vec<u8>>> {
        let reply = reply.clone();
        Box::pin(async move { Ok(reply) })
    })
}

#[tokio::test]
async fn appends_reads_and_heads_check_against_the_service_key() {
    let membership = Membership::default_svc();
    let client = membership.client();
    let capability = log(1);
    let appended = client
        .append(&capability, &[b"one".to_vec(), b"two".to_vec()])
        .await
        .unwrap();
    let page = client
        .read(&capability, &anchor(&membership.key, &capability))
        .await
        .unwrap();
    assert_eq!(page.entries, [Bytes(b"one".to_vec()), Bytes(b"two".to_vec())]);
    let moved = client.heads(&[capability, log(2)]).await.unwrap();
    let (head, empty) = (moved[0].as_ref().unwrap(), moved[1].as_ref().unwrap());
    assert_eq!((moved.len(), head.length, head.hash, empty.length), (2, 2, appended.head.hash, 0));
}

#[tokio::test]
async fn only_a_client_that_sets_the_clock_records_head_times() {
    let membership = Membership::default_svc();
    let lag = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            - 3_600_000
    };
    clock::set(lag);
    let capability = log(1);
    let foreign = ServeClient::for_service(
        membership.post_in_process(),
        &membership.wire("foreign.example"),
        false,
    )
    .unwrap();
    foreign.append(&capability, &[b"one".to_vec()]).await.unwrap();
    foreign
        .read(&capability, &anchor(&membership.key, &capability))
        .await
        .unwrap();
    foreign.heads(&[capability]).await.unwrap();
    assert_eq!(clock::corrected(), clock::now());

    let own = ServeClient::for_service(
        membership.post_in_process(),
        &membership.wire("own.example"),
        true,
    )
    .unwrap();
    own.heads(&[capability]).await.unwrap();
    assert!(clock::corrected().abs_diff(clock::now() + 3_600_000) < 5_000);
}

#[tokio::test]
async fn heads_ask_256_logs_to_a_request_and_answer_each() {
    let membership = Membership::default_svc();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let post = membership.post_in_process();
    let counting: Post = {
        let requests = requests.clone();
        Arc::new(move |domain: String, route: &'static str, body: Vec<u8>| {
            requests.lock().unwrap().push(body.clone());
            post(domain, route, body)
        })
    };
    let client =
        ServeClient::for_service(counting, &membership.wire("membership.example"), false).unwrap();
    membership
        .client()
        .append(&log(7), &[b"x".to_vec()])
        .await
        .unwrap();
    let distinct = |i: u16| {
        let mut capability = [0; 32];
        capability[..2].copy_from_slice(&i.to_be_bytes());
        capability
    };
    let capabilities: Vec<[u8; 32]> = (0..600).map(distinct).chain([log(7)]).collect();
    let moved = client.heads(&capabilities).await.unwrap();
    let lengths: Vec<u64> = moved
        .iter()
        .map(|answer| answer.as_ref().unwrap().length)
        .collect();
    assert_eq!(lengths, [vec![0; 600], vec![1]].concat());
    assert_eq!(
        moved[600].as_ref().unwrap().log_ref,
        head::reference(&membership.key.verifying_key().to_bytes(), &log(7))
    );
    assert_eq!(requests.lock().unwrap().len(), 3, "601 logs ask for 256 at a time");
}

#[tokio::test]
async fn wrong_key_forged_proofs_refusals_and_expiries_are_rejected() {
    let served = Membership::default_svc();
    let other = Membership::default_svc();
    let wrong = ServeClient::for_service(
        served.post_in_process(),
        &other.wire("membership.example"),
        false,
    )
    .unwrap();
    assert!(wrong.heads(&[log(1)]).await.unwrap_err().is::<WrongDirectory>());
    assert!(wrong.append(&log(1), &[b"x".to_vec()]).await.unwrap_err().is::<WrongDirectory>());
    assert!(
        wrong
            .read(&log(1), &anchor(&other.key, &log(1)))
            .await
            .unwrap_err()
            .is::<WrongDirectory>()
    );

    // Refusals act only when signed by the authority key.
    let request = serde_json::to_vec(&membership::Append {
        capability: log(1),
        entries: vec![Bytes(b"x".to_vec())],
    })
    .unwrap();
    let refused = |sig: [u8; 64]| {
        serde_json::to_vec(&Answer::<()>::Refused {
            refusal: Refusal::Rate,
            sig: Bytes(sig.to_vec()),
        })
        .unwrap()
    };
    let signed = served
        .key
        .sign(&refusal_message(Refusal::Rate, &request))
        .to_bytes();
    let mk = |reply: Vec<u8>| {
        ServeClient::for_service(answering(reply), &served.wire("membership.example"), false)
            .unwrap()
    };
    let err = mk(refused(signed)).append(&log(1), &[b"x".to_vec()]).await.unwrap_err();
    assert!(err.downcast_ref::<Refused>().is_some_and(|r| r.0 == Refusal::Rate));
    assert!(mk(refused([9; 64])).append(&log(1), &[b"x".to_vec()]).await.unwrap_err().is::<WrongDirectory>());

    // Tampered page entry fails hash-chain verification.
    let cap = log(3);
    served.client().append(&cap, &[b"one".to_vec()]).await.unwrap();
    let post = served.post_in_process();
    let tampered: Post = Arc::new(move |domain: String, route: &'static str, body: Vec<u8>| {
        let post = post.clone();
        Box::pin(async move {
            let reply = post(domain, route, body).await?;
            let Answer::Ok(mut page) = serde_json::from_slice::<Answer<membership::Page>>(&reply)?
            else {
                return Ok(reply);
            };
            page.entries[0] = Bytes(b"forged".to_vec());
            Ok(serde_json::to_vec(&Answer::Ok(page))?)
        }) as BoxFuture<anyhow::Result<Vec<u8>>>
    });
    let client =
        ServeClient::for_service(tampered, &served.wire("membership.example"), false).unwrap();
    assert!(
        client
            .read(&cap, &anchor(&served.key, &cap))
            .await
            .unwrap_err()
            .is::<InvalidProof>()
    );

    // Expiries act only when signed for the requested log.
    let (cap1, cap2) = (log(1), log(2));
    served.client().append(&cap1, &[b"one".to_vec()]).await.unwrap();
    clock::set(|| FAR);
    while served.service.expire().await {}
    let key = served.key.verifying_key().to_bytes();
    let (r1, r2) = (head::reference(&key, &cap1), head::reference(&key, &cap2));
    let anc = anchor(&served.key, &cap1);
    let expired = served.client();
    assert_eq!(expired.read(&cap1, &anc).await.unwrap_err().downcast_ref::<Expired>().map(|e| e.0), Some(r1));
    assert_eq!(expired.append(&cap1, &[b"two".to_vec()]).await.unwrap_err().downcast_ref::<Expired>().map(|e| e.0), Some(r1));
    assert_eq!(expired.heads(&[cap1]).await.unwrap()[0].as_ref().unwrap_err().log_ref, r1);

    let sign_msg = |msg: Vec<u8>| Bytes(served.key.sign(&msg).to_bytes().to_vec());
    let unsigned = Bytes(vec![9; 64]);
    let read_exp = |sig: Bytes| serde_json::to_vec(&Answer::<Page>::Expired { sig }).unwrap();
    assert!(mk(read_exp(unsigned.clone())).read(&cap1, &anc).await.unwrap_err().is::<WrongDirectory>());
    assert!(mk(read_exp(sign_msg(expiry_message(&r2)))).read(&cap1, &anc).await.unwrap_err().is::<WrongDirectory>());
    let heads_exp = |expired: Vec<Expiry>| {
        serde_json::to_vec(&Answer::Ok(Moved { heads: vec![], expired })).unwrap()
    };
    for expired in [
        vec![],
        vec![Expiry { log_ref: r1, sig: unsigned }],
        vec![Expiry { log_ref: r2, sig: sign_msg(expiry_message(&r2)) }],
    ] {
        assert!(mk(heads_exp(expired)).heads(&[cap1]).await.unwrap_err().is::<WrongDirectory>());
    }
    let valid_heads = mk(heads_exp(vec![Expiry { log_ref: r1, sig: sign_msg(expiry_message(&r1)) }]))
        .heads(&[cap1])
        .await
        .unwrap();
    assert_eq!(valid_heads[0].as_ref().unwrap_err().log_ref, r1);
}

#[tokio::test]
async fn client_404_suppression_concurrency_and_timeout_bounds() {
    // Reply size & status framing.
    assert!(answered("d", 200, vec![0; membership::MAX_BODY]).is_ok());
    assert!(answered("d", 200, vec![0; membership::MAX_BODY + 1]).is_err());
    assert!(answered("d", 503, Vec::new()).unwrap_err().to_string().contains("answered 503"));

    // 404 stops further calls without echoing remote text.
    let membership = Membership::default_svc();
    let asked = Arc::new(AtomicUsize::new(0));
    let post404: Post = {
        let asked = asked.clone();
        Arc::new(move |domain: String, _: &'static str, _: Vec<u8>| -> BoxFuture<anyhow::Result<Vec<u8>>> {
            asked.fetch_add(1, Ordering::SeqCst);
            let reply = answered(&domain, 404, b"<script>x</script>".to_vec());
            Box::pin(async move { reply })
        })
    };
    let c404 = ServeClient::for_service(post404, &membership.wire("membership.example"), false).unwrap();
    for _ in 0..2 {
        let err = c404.heads(&[log(1)]).await.unwrap_err();
        assert!(err.is::<Unsupported>() && err.to_string() == "the membership service at membership.example runs another minor");
    }
    assert_eq!(asked.load(Ordering::SeqCst), 1);

    // At most 3 concurrent in-flight requests per client; 4th times out waiting for a slot;
    // queued waiter rechecks 404 after acquiring slot.
    let (now_cnt, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let base = membership.post_in_process();
    let slow: Post = {
        let (now_cnt, peak) = (now_cnt.clone(), peak.clone());
        Arc::new(move |domain: String, route: &'static str, body: Vec<u8>| -> BoxFuture<anyhow::Result<Vec<u8>>> {
            let (now_cnt, peak, base) = (now_cnt.clone(), peak.clone(), base.clone());
            Box::pin(async move {
                peak.fetch_max(now_cnt.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(15)).await;
                now_cnt.fetch_sub(1, Ordering::SeqCst);
                base(domain, route, body).await
            })
        })
    };
    let c_conc = ServeClient::for_service(slow, &membership.wire("membership.example"), false).unwrap();
    let tasks: Vec<_> = (0..10)
        .map(|i| {
            let c = c_conc.clone();
            tokio::spawn(async move { c.heads(&[log(i)]).await })
        })
        .collect();
    for t in tasks {
        t.await.unwrap().unwrap();
    }
    assert_eq!(peak.load(Ordering::SeqCst), 3);

    // Per-request timeout bounds both hanging posts and waiting for an in-flight slot, and queued
    // waiters recheck 404 after acquiring a slot.
    let calls = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(tokio::sync::Notify::new());
    let release_404 = Arc::new(tokio::sync::Notify::new());
    let release_rest = Arc::new(tokio::sync::Notify::new());
    let gated: Post = {
        let (calls, started, release_404, release_rest) = (
            calls.clone(),
            started.clone(),
            release_404.clone(),
            release_rest.clone(),
        );
        Arc::new(move |domain: String, _: &'static str, _: Vec<u8>| -> BoxFuture<anyhow::Result<Vec<u8>>> {
            let n = calls.fetch_add(1, Ordering::SeqCst);
            let (started, release_404, release_rest) =
                (started.clone(), release_404.clone(), release_rest.clone());
            Box::pin(async move {
                if n + 1 == 3 {
                    started.notify_one();
                }
                if n == 0 {
                    release_404.notified().await;
                    answered(&domain, 404, Vec::new())
                } else {
                    release_rest.notified().await;
                    answered(&domain, 503, Vec::new())
                }
            })
        })
    };
    let c_gated = ServeClient::for_service(gated, &membership.wire("membership.example"), false).unwrap();
    let mut holders = Vec::new();
    for i in 0..3 {
        let c = c_gated.clone();
        holders.push(tokio::spawn(async move { c.heads(&[log(i)]).await }));
    }
    if calls.load(Ordering::SeqCst) < 3 {
        started.notified().await;
    }
    let timed_err = c_gated
        .with_timeout(Duration::from_millis(40))
        .heads(&[log(8)])
        .await
        .unwrap_err();
    assert!(timed_err.to_string().contains("timed out"), "{timed_err}");

    let waiter = tokio::spawn({
        let c = c_gated.clone();
        async move { c.heads(&[log(9)]).await }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    release_404.notify_one();
    assert!(waiter.await.unwrap().unwrap_err().is::<Unsupported>());
    release_rest.notify_waiters();
    for h in holders {
        let _ = h.await;
    }
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

#[tokio::test(start_paused = true)]
async fn a_404_backoff_expires_and_recovers() {
    let membership = Membership::default_svc();
    let real_post = membership.post_in_process();
    let calls = Arc::new(AtomicUsize::new(0));
    let post: Post = {
        let calls = calls.clone();
        Arc::new(move |domain: String, route: &'static str, body: Vec<u8>| -> BoxFuture<anyhow::Result<Vec<u8>>> {
            let n = calls.fetch_add(1, Ordering::SeqCst);
            let real_post = real_post.clone();
            Box::pin(async move {
                if n == 0 {
                    answered(&domain, 404, b"transient proxy 404".to_vec())
                } else {
                    real_post(domain, route, body).await
                }
            })
        })
    };
    let client = ServeClient::for_service(post, &membership.wire("membership.example"), false).unwrap();
    assert!(client.heads(&[log(1)]).await.unwrap_err().is::<Unsupported>());
    assert!(client.heads(&[log(1)]).await.unwrap_err().is::<Unsupported>());
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    tokio::time::advance(UNSUPPORTED_BACKOFF + Duration::from_secs(1)).await;
    assert_eq!(client.heads(&[log(1)]).await.unwrap().len(), 1);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn routes_signed_heads_refusals_and_startup_expiry() {
    clock::set(fixed);
    let http = Membership::default_svc();
    assert!(Route::parse("/membership/3/append").is_none());
    assert!(matches!(Route::parse("/membership/6/heads"), Some(Route::Heads)));

    let Answer::Ok(appended) = http
        .route_post::<Appended>(Route::Append, "192.0.2.1", &append_body(7, &one(b"one")))
        .await
    else {
        panic!("append refused");
    };
    assert!(appended.head.verify(&http.verifying_key()));
    let read = serde_json::to_vec(&Read { capability: [7; 32], after: 0 }).unwrap();
    let Answer::Ok(page) = http.route_post::<Page>(Route::Read, "192.0.2.1", &read).await else {
        panic!("read refused");
    };
    assert_eq!(page.entries, [Bytes(b"one".to_vec())]);
    assert!(page.head.verify(&http.verifying_key()));
    let heads = |logs| serde_json::to_vec(&Heads { logs }).unwrap();
    let Answer::Ok(moved) = http
        .route_post::<Moved>(Route::Heads, "192.0.2.1", &heads(vec![Known([7; 32], 0), Known([8; 32], 0)]))
        .await
    else {
        panic!("heads refused");
    };
    assert_eq!((moved.heads.len(), moved.heads[0].length), (1, 1));
    assert!(moved.heads[0].verify(&http.verifying_key()));

    // Signed refusals over request bytes and refusal code.
    let Answer::<()>::Refused { refusal, sig } = http.route_post(Route::Append, "192.0.2.1", b"{}").await else {
        panic!("accepted");
    };
    assert!(matches!(refusal, Refusal::Policy));
    assert!(http.signed_refusal(Refusal::Policy, b"{}", &sig));
    assert!(!http.signed_refusal(Refusal::Policy, b"{ }", &sig));
    assert!(!http.signed_refusal(Refusal::Busy, b"{}", &sig));
    let oversized = append_body(7, &[vec![1; (1 << 20) + 1]]);
    let Answer::<()>::Refused { refusal, sig } = http.route_post(Route::Append, "192.0.2.1", &oversized).await else {
        panic!("accepted");
    };
    assert!(matches!(refusal, Refusal::Policy) && http.signed_refusal(Refusal::Policy, &oversized, &sig));

    // Logs past retention while down are expired as the service starts.
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let store = fast_store(&state);
    store.append(&store.log(&[7; 32]), &[Bytes(b"old".to_vec())]).unwrap();
    clock::set(|| T0 + 2 * DAY_MS);
    store.append(&store.log(&[8; 32]), &[Bytes(b"live".to_vec())]).unwrap();
    drop(store);

    clock::set(|| T0 + 8 * DAY_MS);
    let store = Store::open(&state).unwrap();
    let key = SigningKey::from_bytes(&store.key().to_bytes());
    let restarted = Membership { _dir: dir, service: Service::new(store, Policy::default()), key };
    let reference = head::reference(restarted.verifying_key().as_bytes(), &[7; 32]);
    let read_cap = |c| serde_json::to_vec(&Read { capability: [c; 32], after: 0 }).unwrap();
    let Answer::<Page>::Expired { sig } = restarted.route_post(Route::Read, "192.0.2.1", &read_cap(7)).await else {
        panic!("read answered");
    };
    assert!(restarted.signed_expiry(&reference, &sig));
    let Answer::Ok(live_page) = restarted.route_post::<Page>(Route::Read, "192.0.2.1", &read_cap(8)).await else {
        panic!("live log refused");
    };
    assert_eq!(live_page.entries, [Bytes(b"live".to_vec())]);
}

static STEP_NOW: AtomicU64 = AtomicU64::new(T0);

#[tokio::test]
async fn per_source_ipv4_mapped_ipv6_48_and_window_rollover_quotas() {
    clock::set(fixed);
    // IPv4 + IPv4-mapped IPv6 share one bucket; IPv6 shares one bucket per /48.
    let http = Membership::new(Policy { appends_per_minute: 2, ..Policy::default() });
    assert!(http.append_refusal("192.0.2.1", 1, &one(b"x")).await.is_none());
    assert!(http.append_refusal("::ffff:192.0.2.1", 1, &one(b"x")).await.is_none());
    assert!(matches!(http.append_refusal("192.0.2.1", 1, &one(b"x")).await, Some(Refusal::Rate)));
    assert!(http.append_refusal("192.0.2.2", 1, &one(b"x")).await.is_none());

    assert!(http.append_refusal("2001:db8:1:1::1", 1, &one(b"x")).await.is_none());
    assert!(http.append_refusal("2001:db8:1:99::2", 1, &one(b"x")).await.is_none());
    assert!(matches!(http.append_refusal("2001:db8:1:ff::3", 1, &one(b"x")).await, Some(Refusal::Rate)));
    assert!(http.append_refusal("2001:db8:2:1::1", 1, &one(b"x")).await.is_none());

    // New logs per day + reads/heads shared budget.
    let logs = Membership::new(Policy { new_logs_per_day: 2, ..Policy::default() });
    assert!(logs.append_refusal("192.0.2.1", 1, &one(b"x")).await.is_none());
    assert!(logs.append_refusal("192.0.2.1", 2, &one(b"x")).await.is_none());
    assert!(matches!(logs.append_refusal("192.0.2.1", 3, &one(b"x")).await, Some(Refusal::Rate)));
    assert!(logs.append_refusal("192.0.2.1", 1, &one(b"y")).await.is_none());

    let reads = Membership::new(Policy { reads_per_minute: 2, read_bytes_per_minute: 1, ..Policy::default() });
    let read = serde_json::to_vec(&Read { capability: [1; 32], after: 0 }).unwrap();
    assert!(matches!(reads.route_post::<Page>(Route::Read, "192.0.2.1", &read).await, Answer::Ok(_)));
    assert!(matches!(reads.route_post::<Page>(Route::Read, "192.0.2.1", &read).await, Answer::Refused { refusal: Refusal::Rate, .. }));

    // Window rollover renews budget.
    let renew = Membership::new(Policy { appends_per_minute: 1, ..Policy::default() });
    clock::set(|| STEP_NOW.load(Ordering::SeqCst));
    assert!(renew.append_refusal("192.0.2.1", 1, &one(b"x")).await.is_none());
    assert!(matches!(renew.append_refusal("192.0.2.1", 1, &one(b"x")).await, Some(Refusal::Rate)));
    STEP_NOW.fetch_add(60_000, Ordering::SeqCst);
    assert!(renew.append_refusal("192.0.2.1", 1, &one(b"x")).await.is_none());
}

/// Peak load benchmark (`cargo test --release -p lmk-membership --test integration -- --ignored --nocapture`).
#[test]
#[ignore]
fn the_store_takes_the_targets_peak() {
    const APPENDS: usize = 20_000;
    const LOGS: usize = 5_000;
    let dir = tempfile::tempdir().unwrap();
    let store = Store::initialize(&dir.path().join("state")).unwrap();
    let logs: Vec<_> = (0..LOGS).map(|_| store.log(&lmk_proto::random::random::<32>())).collect();
    let entry = Bytes(vec![7; 8 << 10]);
    let started = Instant::now();
    let (mut appends, mut reads) = (0, 0);
    for i in 0..APPENDS {
        store.append(&logs[i % LOGS], std::slice::from_ref(&entry)).unwrap();
        appends += 1;
        for j in 0..9 {
            store.read(&logs[(i + j * 7) % LOGS], 0).unwrap();
            reads += 1;
        }
    }
    let seconds = started.elapsed().as_secs_f64();
    println!("{appends} appends and {reads} reads in {seconds:.1} s: {:.0} appends/s with {:.0} reads/s", appends as f64 / seconds, reads as f64 / seconds);
}
