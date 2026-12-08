//! Plane 2 HTTP carrier service (`POST /sf/1/{put,pull,watch}`).
//!
//! Completely isolated from Plane 1 (`lmk_membership::service::Service`): owns its own
//! [`InFlightGate`], watch concurrency gate, [`Quota`] maps, `write_work(1)` and `read_work(4)`
//! semaphores, [`MailboxStore`], and [`WatchHub`].

use std::{
    collections::HashSet,
    fmt,
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::Result;
use ed25519_dalek::VerifyingKey;
use http::{HeaderMap, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Limited};
use hyper::body::{Bytes, Incoming};
use lmk_membership::quota::{AdmitError, InFlightGate, Quota, Source};
use lmk_proto::{
    clock::now,
    sf::{
        HEADER_FULL, HEADER_PK, HEADER_SIG, HEADER_STORE_EPOCH, HEADER_TAG, PutResponse,
        SF_BUCKETS, SF_PULL_MAX_BYTES, SF_PULL_MAX_LIMIT, SF_TTL_SECS, SF_WATCH_MAX_TAGS,
        SF_WATCH_MAX_TIMEOUT_MS, WatchReady, WatchRequest, WatchResponse, is_valid_bucket,
        tag_from_pk, verify_put,
    },
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::{
    sync::Semaphore,
    task::JoinHandle,
    time::{Instant, timeout},
};

use crate::{
    BoxBody, ReadError, StreamBody, arm_h2_small_drain, clear_stream_deadline, full_body,
    read_limited_body,
    carrier::{
        store::{
            FullScope, MailboxStore, PullEncoded, PutError, SF_DISK_DEFAULT, SF_RAM_DISK_DEFAULT,
            StoreConfig, effective_disk,
        },
        watch::{WatchGuard, WatchHub},
    },
};

/// Internal tuning constants.
pub const SF_TAG_BYTES: u64 = 128 << 20;
pub const SF_TAG_ITEMS: u64 = 8_192;
/// Default divisor applied to `sf_disk` for the per-source live-byte cap (`sf_disk / 16`).
pub const SF_SOURCE_DISK_DIVISOR: u64 = 16;
pub const SF_PUTS_PER_MIN: u32 = 600;
pub const SF_PULLS_PER_MIN: u32 = 600;
pub const SF_PULL_MIB_PER_MIN: u64 = 256;
pub const SF_NEW_TAGS_PER_DAY: u64 = 2_000;
pub const SF_WATCHES_PER_SOURCE: usize = 16;
pub const SF_WATCHES_PER_MIN: u32 = 600;

/// Maximum request body sizes for `/sf/1/*`.
pub const SF_MAX_PUT_BYTES: usize = SF_BUCKETS[SF_BUCKETS.len() - 1]; // 16 MiB + 64 KiB
pub const SF_MAX_PULL_REQ_BYTES: usize = 4 << 10;
pub const SF_MAX_WATCH_REQ_BYTES: usize = 16 << 10;

/// Per-route timeouts.
pub const SF_PUT_REQ_TIMEOUT: Duration = Duration::from_secs(120);
pub const SF_PUT_CHUNK_STALL: Duration = Duration::from_secs(10);
pub const SF_PUT_RESP_TIMEOUT: Duration = Duration::from_secs(15);
pub const SF_PULL_REQ_TIMEOUT: Duration = Duration::from_secs(5);
pub const SF_PULL_RESP_TIMEOUT: Duration = Duration::from_secs(180);
pub const SF_PULL_CHUNK_STALL: Duration = Duration::from_secs(20);
pub const SF_WATCH_BODY_TIMEOUT: Duration = Duration::from_secs(2);
pub const SF_WATCH_REQ_TIMEOUT: Duration = SF_WATCH_BODY_TIMEOUT;
pub const SF_WATCH_RESP_TIMEOUT: Duration = Duration::from_secs(15);

const DB_WAIT: Duration = Duration::from_secs(2);
const MAINTAIN_INTERVAL: Duration = Duration::from_secs(10);
const VERIFY_OFFLOAD_THRESHOLD: usize = 64 << 10;
/// Cap long-window (24h) quota tracked sources to bound worst-case RAM on 1 GB VPS hosts.
const LONG_WINDOW_MAX_SOURCES: usize = 65_536;

const MINUTE_MS: u64 = 60_000;
const DAY_MS: u64 = 86_400_000;

/// Operator and test configuration for [`CarrierService`].
#[derive(Clone)]
pub struct CarrierPolicy {
    /// Directory for `carrier.db`; defaults to `ServeConfig.state` when `None`.
    pub state: Option<PathBuf>,
    /// Logical storage ceiling in bytes (default 16 GiB, or 512 MiB when `ram_only`).
    pub disk: u64,
    /// Optional explicit OS filesystem free-space floor in bytes (`None` -> `max(1 GiB, fs_total/10)`).
    pub min_free: Option<u64>,
    /// Uniform retention TTL (`1h..=30d`, default `7d`).
    pub ttl: Duration,
    /// Run `MailboxStore` in SQLite `:memory:` (ephemeral).
    pub ram_only: bool,
    /// Per-source in-flight bytes cap (default 64 MiB).
    pub bytes_at_once: u64,
    /// Global in-flight bytes cap (default 512 MiB).
    pub bytes_at_once_in_all: u64,
    /// Per-source concurrent PUT/PULL requests (default 16).
    pub requests_at_once: usize,
    /// Global concurrent `/sf/1/watch` long-polls (default 16384).
    pub watches_total: usize,
    /// Per-source concurrent `/sf/1/watch` long-polls (default 16).
    pub watches_per_source: usize,
    /// Per-source `/sf/1/watch` requests per minute (default 600).
    pub watches_per_minute: u32,
    /// Per-source PUT byte quota per day in bytes (default 2048 MiB).
    pub put_bytes_per_day: u64,
    /// Per-source PUT requests per minute (default 600).
    pub puts_per_minute: u32,
    /// Per-source PULL requests per minute (default 600).
    pub pulls_per_minute: u32,
    /// Per-source PULL bytes per minute (default 256 MiB).
    pub pull_bytes_per_minute: u64,
    /// Per-source newly created tags per day (default 2000).
    pub new_tags_per_day: u64,
    /// Per-tag byte ceiling (default 128 MiB).
    pub tag_bytes: u64,
    /// Per-tag item count ceiling (default 8192).
    pub tag_items: u64,
    /// Per-source maximum live payload bytes held across all tags (`None` -> `disk / 16`, `Some(0)` -> disabled).
    pub max_source_bytes: Option<u64>,
    /// Maximum tracked sources per short-window quota (day-window quotas are capped at 65,536).
    pub sources: usize,
    /// Background maintenance cadence (default `10 s`).
    pub maintain_interval: Duration,
    /// Per-stream total drain deadline on `/sf/1/pull` responses (default `180 s`).
    pub pull_resp_timeout: Duration,
    /// Per-stream chunk-stall deadline on `/sf/1/pull` responses (default `20 s`).
    pub pull_chunk_stall: Duration,
    /// Request body total timeout on `/sf/1/put` (default `120 s`).
    pub put_req_timeout: Duration,
    /// Request body per-chunk stall timeout on `/sf/1/put` (default `10 s`).
    pub put_chunk_stall: Duration,
    /// Request body timeout on `/sf/1/watch` (default `2 s`).
    pub watch_body_timeout: Duration,
}

impl fmt::Debug for CarrierPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CarrierPolicy")
            .field("disk", &self.disk)
            .field("min_free", &self.min_free)
            .field("ttl", &self.ttl)
            .field("ram_only", &self.ram_only)
            .field("max_source_bytes", &self.max_source_bytes)
            .field("bytes_at_once", &self.bytes_at_once)
            .field("bytes_at_once_in_all", &self.bytes_at_once_in_all)
            .field("watches_total", &self.watches_total)
            .finish_non_exhaustive()
    }
}

impl Default for CarrierPolicy {
    fn default() -> Self {
        Self {
            state: None,
            disk: SF_DISK_DEFAULT,
            min_free: None,
            ttl: Duration::from_secs(SF_TTL_SECS),
            ram_only: false,
            bytes_at_once: 64 << 20,
            bytes_at_once_in_all: 512 << 20,
            requests_at_once: 16,
            watches_total: 16_384,
            watches_per_source: SF_WATCHES_PER_SOURCE,
            watches_per_minute: SF_WATCHES_PER_MIN,
            put_bytes_per_day: 2_048 << 20,
            puts_per_minute: SF_PUTS_PER_MIN,
            pulls_per_minute: SF_PULLS_PER_MIN,
            pull_bytes_per_minute: SF_PULL_MIB_PER_MIN << 20,
            new_tags_per_day: SF_NEW_TAGS_PER_DAY,
            tag_bytes: SF_TAG_BYTES,
            tag_items: SF_TAG_ITEMS,
            max_source_bytes: None,
            sources: 1 << 20,
            maintain_interval: MAINTAIN_INTERVAL,
            pull_resp_timeout: SF_PULL_RESP_TIMEOUT,
            pull_chunk_stall: SF_PULL_CHUNK_STALL,
            put_req_timeout: SF_PUT_REQ_TIMEOUT,
            put_chunk_stall: SF_PUT_CHUNK_STALL,
            watch_body_timeout: SF_WATCH_BODY_TIMEOUT,
        }
    }
}

impl CarrierPolicy {
    /// Default policy for `--sf-ram-only` (in-memory store with `512 MiB` logical cap).
    pub fn ram_only_default() -> Self {
        Self {
            ram_only: true,
            disk: SF_RAM_DISK_DEFAULT,
            ..Self::default()
        }
    }

    pub fn effective_disk(&self) -> u64 {
        effective_disk(self.ram_only, self.disk)
    }

    /// Resolves the effective per-source live-byte cap:
    /// `None` => `Some(max(1, disk / 16))`, `Some(0)` => `None`, `Some(n)` => `Some(n)`.
    pub fn resolved_max_source_bytes(&self) -> Option<u64> {
        let disk = self.effective_disk();
        match self.max_source_bytes {
            None => Some((disk / SF_SOURCE_DISK_DIVISOR).max(1)),
            Some(0) => None,
            Some(n) => Some(n),
        }
    }

    pub fn store_config(&self) -> StoreConfig {
        StoreConfig {
            sf_disk: self.effective_disk(),
            sf_min_free: self.min_free,
            sf_ttl: self.ttl,
            ram_only: self.ram_only,
            tag_bytes: self.tag_bytes,
            tag_items: self.tag_items,
            max_source_bytes: self.resolved_max_source_bytes(),
        }
    }
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct CarrierBudgets {
    puts: Quota,
    put_bytes_day: Quota,
    new_tags: Quota,
    pulls: Quota,
    pull_bytes: Quota,
    watches: Quota,
}

impl CarrierBudgets {
    fn new(policy: &CarrierPolicy) -> Self {
        let long_sources = policy.sources.min(LONG_WINDOW_MAX_SOURCES);
        Self {
            puts: Quota::new(MINUTE_MS, policy.puts_per_minute.into(), policy.sources),
            put_bytes_day: Quota::new(DAY_MS, policy.put_bytes_per_day, long_sources),
            new_tags: Quota::new(DAY_MS, policy.new_tags_per_day, long_sources),
            pulls: Quota::new(MINUTE_MS, policy.pulls_per_minute.into(), policy.sources),
            pull_bytes: Quota::new(MINUTE_MS, policy.pull_bytes_per_minute, policy.sources),
            watches: Quota::new(MINUTE_MS, policy.watches_per_minute.into(), policy.sources),
        }
    }
}

struct Inner {
    store: Arc<MailboxStore>,
    policy: CarrierPolicy,
    in_flight: InFlightGate,
    watch_gate: InFlightGate,
    budgets: Mutex<CarrierBudgets>,
    write_work: Arc<Semaphore>,
    read_work: Arc<Semaphore>,
    watch_hub: WatchHub,
    _maintainer: Mutex<Option<AbortOnDrop>>,
}

/// Plane 2 carrier service handling `POST /sf/1/{put,pull,watch}`.
#[derive(Clone)]
pub struct CarrierService(Arc<Inner>);

impl fmt::Debug for CarrierService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CarrierService")
            .field("store_epoch", &self.0.store.store_epoch_hex())
            .finish()
    }
}

impl CarrierService {
    /// Opens `MailboxStore` in `default_state` (overridden by `policy.state` if set) and spawns
    /// the background maintenance task.
    pub fn open(default_state: PathBuf, policy: CarrierPolicy) -> Result<Self> {
        let dir = (!policy.ram_only).then(|| policy.state.clone().unwrap_or(default_state));
        let store = Arc::new(MailboxStore::open(dir, policy.store_config())?);
        Ok(Self::from_store(store, policy))
    }

    /// Creates a `CarrierService` over an already-opened [`MailboxStore`].
    pub fn from_store(store: Arc<MailboxStore>, policy: CarrierPolicy) -> Self {
        let in_flight = InFlightGate::new(
            policy.requests_at_once,
            policy.bytes_at_once,
            policy.bytes_at_once_in_all,
        );
        let watch_gate = InFlightGate::with_requests_in_all(
            policy.watches_per_source,
            policy.watches_total,
            u64::MAX,
            u64::MAX,
        );
        let service = Self(Arc::new(Inner {
            store,
            budgets: Mutex::new(CarrierBudgets::new(&policy)),
            policy: policy.clone(),
            in_flight,
            watch_gate,
            write_work: Arc::new(Semaphore::new(1)),
            read_work: Arc::new(Semaphore::new(4)),
            watch_hub: WatchHub::new(),
            _maintainer: Mutex::new(None),
        }));

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let weak = Arc::downgrade(&service.0);
            let interval_dur = policy.maintain_interval.max(Duration::from_millis(50));
            let task = handle.spawn(async move {
                let mut ticker =
                    tokio::time::interval_at(Instant::now() + interval_dur, interval_dur);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    ticker.tick().await;
                    let Some(inner) = weak.upgrade() else {
                        return;
                    };
                    let Ok(permit) = inner.write_work.clone().acquire_owned().await else {
                        return;
                    };
                    let store = inner.store.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        let _permit = permit;
                        if let Err(err) = store.maintain(now()) {
                            tracing::warn!("carrier maintenance deferred: {err}");
                        }
                    })
                    .await;
                }
            });
            *service.0._maintainer.lock().unwrap() = Some(AbortOnDrop(task));
        }

        service
    }

    pub fn store(&self) -> &Arc<MailboxStore> {
        &self.0.store
    }

    pub fn store_epoch_hex(&self) -> &str {
        self.0.store.store_epoch_hex()
    }

    pub fn in_flight_bytes(&self) -> u64 {
        self.0.in_flight.in_flight_bytes()
    }

    pub fn in_flight_requests(&self) -> u64 {
        self.0.in_flight.in_flight_requests()
    }

    pub fn active_watches(&self) -> u64 {
        self.0.watch_gate.in_flight_requests()
    }

    /// Aborts the background maintenance task and runs a final truncating SQLite WAL checkpoint.
    pub async fn shutdown(&self) {
        self.0._maintainer.lock().unwrap().take();
        let store = self.0.store.clone();
        match tokio::task::spawn_blocking(move || store.checkpoint()).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => tracing::warn!("carrier shutdown checkpoint failed: {err}"),
            Err(err) => tracing::warn!("carrier shutdown checkpoint panicked: {err}"),
        }
    }

    fn base_response(&self, status: StatusCode) -> http::response::Builder {
        Response::builder()
            .status(status)
            .header(header::CACHE_CONTROL, "no-store")
            .header(HEADER_STORE_EPOCH, self.0.store.store_epoch_hex())
    }

    fn empty_response(&self, status: StatusCode) -> http::Result<Response<BoxBody>> {
        arm_h2_small_drain();
        self.base_response(status).body(full_body(""))
    }

    fn retry_response(
        &self,
        status: StatusCode,
        retry_after_secs: u64,
    ) -> http::Result<Response<BoxBody>> {
        arm_h2_small_drain();
        self.base_response(status)
            .header(header::RETRY_AFTER, retry_after_secs.max(1).to_string())
            .body(full_body(""))
    }

    fn storage_full_response(&self, scope: FullScope) -> http::Result<Response<BoxBody>> {
        arm_h2_small_drain();
        self.base_response(StatusCode::INSUFFICIENT_STORAGE)
            .header(header::RETRY_AFTER, "60")
            .header(HEADER_FULL, scope.as_header_value())
            .header(header::CONTENT_TYPE, "application/json")
            .body(full_body(r#"{"error":"storage_full"}"#))
    }

    /// Dispatches a request under `/sf/1/*`.
    pub async fn handle(
        &self,
        peer: IpAddr,
        req: Request<Incoming>,
    ) -> http::Result<Response<BoxBody>> {
        if req.headers().contains_key(header::ORIGIN) {
            return self.empty_response(StatusCode::FORBIDDEN);
        }
        let route = match req.uri().path() {
            "/sf/1/put" => CarrierRoute::Put,
            "/sf/1/pull" => CarrierRoute::Pull,
            "/sf/1/watch" => CarrierRoute::Watch,
            _ => {
                return self
                    .base_response(StatusCode::NOT_FOUND)
                    .body(full_body("not found"));
            }
        };
        if req.method() != Method::POST {
            return self
                .base_response(StatusCode::METHOD_NOT_ALLOWED)
                .header(header::ALLOW, "POST")
                .body(full_body(""));
        }
        match route {
            CarrierRoute::Put => self.handle_put(peer, req).await,
            CarrierRoute::Pull => self.handle_pull(peer, req).await,
            CarrierRoute::Watch => self.handle_watch(peer, req).await,
        }
    }

    async fn handle_put(
        &self,
        peer: IpAddr,
        req: Request<Incoming>,
    ) -> http::Result<Response<BoxBody>> {
        let PutHeaders {
            tag,
            pk,
            sig,
            content_len,
        } = match PutHeaders::parse(req.headers(), &self.0.policy) {
            Ok(parsed) => parsed,
            Err(status) => return self.empty_response(status),
        };

        let Some(mut admission) = self.0.in_flight.admit(peer, content_len as u64) else {
            return self.retry_response(StatusCode::SERVICE_UNAVAILABLE, 1);
        };

        // Charge `puts` + `put_bytes_day` upfront from required `Content-Length` so floods,
        // timeouts, bad signatures, and dedup hits all burn quota before touching disk/crypto.
        let at = now();
        let source = admission.source();
        if let Err(retry_after) = self.charge_put_quotas(at, source, content_len as u64) {
            return self.retry_response(StatusCode::TOO_MANY_REQUESTS, retry_after);
        }

        clear_stream_deadline();
        let body_bytes = match read_limited_body(
            req.into_body(),
            content_len,
            self.0.policy.put_req_timeout,
            self.0.policy.put_chunk_stall,
        )
        .await
        {
            Ok(bytes) => bytes,
            Err(err) => return self.empty_response(err.into()),
        };

        if body_bytes.len() != content_len || !is_valid_bucket(body_bytes.len()) {
            return self.empty_response(StatusCode::BAD_REQUEST);
        }

        let (sha256, valid, body_bytes) = if body_bytes.len() > VERIFY_OFFLOAD_THRESHOLD {
            match tokio::task::spawn_blocking(move || {
                let digest: [u8; 32] = Sha256::digest(&body_bytes).into();
                let ok = verify_put(&pk, &tag, &digest, &sig);
                (digest, ok, body_bytes)
            })
            .await
            {
                Ok(res) => res,
                Err(_) => return self.empty_response(StatusCode::INTERNAL_SERVER_ERROR),
            }
        } else {
            let digest: [u8; 32] = Sha256::digest(&body_bytes).into();
            let ok = verify_put(&pk, &tag, &digest, &sig);
            (digest, ok, body_bytes)
        };

        if !valid {
            return self.empty_response(StatusCode::FORBIDDEN);
        }

        let Ok(Ok(permit)) = timeout(DB_WAIT, self.0.write_work.clone().acquire_owned()).await
        else {
            return self.retry_response(StatusCode::SERVICE_UNAVAILABLE, 1);
        };

        let source_key = self.0.store.source_key_for_ip(peer);
        let inner = self.0.clone();
        let put_outcome = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let res = inner.store.put_for_source(
                Some(&source_key),
                &tag,
                &sha256,
                &body_bytes,
                at,
                || inner.budgets.lock().unwrap().new_tags.take(at, source, 1),
            )?;
            if !res.deduplicated {
                inner.watch_hub.notify(&tag, res.seq);
            }
            Ok(res)
        })
        .await;

        let res = match put_outcome {
            Ok(Ok(res)) => res,
            Ok(Err(PutError::RateLimited)) => {
                let retry_after = self.0.budgets.lock().unwrap().new_tags.retry_after_secs(at);
                return self.retry_response(StatusCode::TOO_MANY_REQUESTS, retry_after);
            }
            Ok(Err(PutError::StorageFull { scope })) => {
                return self.storage_full_response(scope);
            }
            Ok(Err(PutError::TooLarge)) => return self.empty_response(StatusCode::BAD_REQUEST),
            Ok(Err(PutError::Db(_))) | Err(_) => {
                return self.empty_response(StatusCode::INTERNAL_SERVER_ERROR);
            }
        };

        let resp_body = match serde_json::to_vec(&PutResponse {
            seq: res.seq,
            sha256: hex::encode(sha256),
        }) {
            Ok(bytes) => bytes,
            Err(_) => return self.empty_response(StatusCode::INTERNAL_SERVER_ERROR),
        };
        let _ = admission.try_resize((resp_body.len() as u64).min(admission.bytes()));

        self.base_response(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(StreamBody::boxed(
                Bytes::from(resp_body),
                SF_PUT_RESP_TIMEOUT,
                SF_PUT_RESP_TIMEOUT,
                Some(admission),
            ))
    }

    async fn handle_pull(
        &self,
        peer: IpAddr,
        req: Request<Incoming>,
    ) -> http::Result<Response<BoxBody>> {
        let Some(mut req_admission) = self.0.in_flight.admit(peer, SF_MAX_PULL_REQ_BYTES as u64)
        else {
            return self.retry_response(StatusCode::SERVICE_UNAVAILABLE, 1);
        };

        clear_stream_deadline();
        let body_bytes =
            match read_limited(req.into_body(), SF_MAX_PULL_REQ_BYTES, SF_PULL_REQ_TIMEOUT).await {
                Ok(bytes) => bytes,
                Err(err) => return self.empty_response(err.into()),
            };

        let PullQuery { tag, after, limit } = match PullQuery::parse(&body_bytes) {
            Ok(query) => query,
            Err(status) => return self.empty_response(status),
        };

        let at = now();
        let source = req_admission.source();
        if let Err(retry_after) = self.check_and_charge_pull_req(at, source) {
            return self.retry_response(StatusCode::TOO_MANY_REQUESTS, retry_after);
        }

        let headroom = self
            .0
            .in_flight
            .available_bytes(peer, req_admission.bytes())
            .min(SF_PULL_MAX_BYTES as u64) as usize;
        if headroom < 9 {
            return self.retry_response(StatusCode::SERVICE_UNAVAILABLE, 1);
        }

        let Ok(Ok(permit)) = timeout(DB_WAIT, self.0.read_work.clone().acquire_owned()).await
        else {
            return self.retry_response(StatusCode::SERVICE_UNAVAILABLE, 1);
        };
        let store = self.0.store.clone();
        let encoded = match tokio::task::spawn_blocking(move || {
            let _permit = permit;
            store.pull_encoded(&tag, after, limit, headroom)
        })
        .await
        {
            Ok(Ok(PullEncoded::Ready(encoded))) => encoded,
            Ok(Ok(PullEncoded::NoHeadroom)) => {
                return self.retry_response(StatusCode::SERVICE_UNAVAILABLE, 1);
            }
            Ok(Err(_)) | Err(_) => return self.empty_response(StatusCode::INTERNAL_SERVER_ERROR),
        };

        self.0
            .budgets
            .lock()
            .unwrap()
            .pull_bytes
            .charge(at, source, encoded.len() as u64);

        if req_admission.try_resize(encoded.len() as u64).is_err() {
            return self.retry_response(StatusCode::SERVICE_UNAVAILABLE, 1);
        }

        self.base_response(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(StreamBody::boxed(
                Bytes::from(encoded),
                self.0.policy.pull_resp_timeout,
                self.0.policy.pull_chunk_stall,
                Some(req_admission),
            ))
    }

    async fn handle_watch(
        &self,
        peer: IpAddr,
        req: Request<Incoming>,
    ) -> http::Result<Response<BoxBody>> {
        let peer_source = Source::from_ip(peer);
        if let Err(retry_after) = self.charge_watch_quota(now(), peer_source) {
            return self.retry_response(StatusCode::TOO_MANY_REQUESTS, retry_after);
        }

        clear_stream_deadline();
        let body_bytes = match read_limited(
            req.into_body(),
            SF_MAX_WATCH_REQ_BYTES,
            self.0.policy.watch_body_timeout,
        )
        .await
        {
            Ok(bytes) => bytes,
            Err(err) => return self.empty_response(err.into()),
        };

        let watch_set = match WatchSet::parse(&body_bytes) {
            Ok(set) => set,
            Err(status) => return self.empty_response(status),
        };

        let watch_admission = match self.0.watch_gate.try_admit(peer, 0) {
            Ok(admission) => admission,
            Err(AdmitError::SourceLimit) => {
                return self.retry_response(StatusCode::TOO_MANY_REQUESTS, 1);
            }
            Err(AdmitError::GlobalLimit) => {
                return self.retry_response(StatusCode::SERVICE_UNAVAILABLE, 1);
            }
        };

        // Subscribe to WatchHub BEFORE DB check so no arrival between snapshot and await is missed.
        let mut watches: Vec<(WatchGuard, u64)> = if watch_set.timeout_ms > 0 {
            watch_set
                .entries
                .iter()
                .map(|&(tag, after)| (self.0.watch_hub.subscribe(tag), after))
                .collect()
        } else {
            Vec::new()
        };

        let Ok(Ok(permit)) = timeout(DB_WAIT, self.0.read_work.clone().acquire_owned()).await
        else {
            return self.retry_response(StatusCode::SERVICE_UNAVAILABLE, 1);
        };
        let store = self.0.store.clone();
        let query_tags: Vec<[u8; 32]> = watch_set.entries.iter().map(|&(tag, _)| tag).collect();
        let db_heads = match tokio::task::spawn_blocking(move || {
            let _permit = permit;
            store.heads(&query_tags)
        })
        .await
        {
            Ok(Ok(heads)) => heads,
            Ok(Err(_)) | Err(_) => return self.empty_response(StatusCode::INTERNAL_SERVER_ERROR),
        };

        let mut immediate = Vec::new();
        for (tag, head) in db_heads {
            if let Some(&(_, after)) = watch_set.entries.iter().find(|&&(t, _)| t == tag)
                && head > after
            {
                immediate.push(WatchReady {
                    tag: hex::encode(tag),
                    head,
                });
            }
        }

        let ready = if !immediate.is_empty() || watch_set.timeout_ms == 0 {
            immediate
        } else {
            let deadline = Instant::now() + Duration::from_millis(watch_set.timeout_ms);
            WatchHub::wait_any(&mut watches, deadline)
                .await
                .into_iter()
                .map(|(tag, head)| WatchReady {
                    tag: hex::encode(tag),
                    head,
                })
                .collect()
        };
        drop(watches);

        let resp_body = match serde_json::to_vec(&WatchResponse { ready }) {
            Ok(bytes) => bytes,
            Err(_) => return self.empty_response(StatusCode::INTERNAL_SERVER_ERROR),
        };

        self.base_response(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(StreamBody::boxed(
                Bytes::from(resp_body),
                SF_WATCH_RESP_TIMEOUT,
                SF_WATCH_RESP_TIMEOUT,
                Some(watch_admission),
            ))
    }

    fn charge_put_quotas(&self, at: u64, source: Source, bytes: u64) -> Result<(), u64> {
        let mut budgets = self.0.budgets.lock().unwrap();
        if !budgets.puts.fits(at, source, 1) {
            return Err(budgets.puts.retry_after_secs(at));
        }
        if !budgets.put_bytes_day.fits(at, source, bytes) {
            return Err(budgets.put_bytes_day.retry_after_secs(at));
        }
        budgets.puts.charge(at, source, 1);
        budgets.put_bytes_day.charge(at, source, bytes);
        Ok(())
    }

    fn check_and_charge_pull_req(&self, at: u64, source: Source) -> Result<(), u64> {
        let mut budgets = self.0.budgets.lock().unwrap();
        if !budgets.pulls.fits(at, source, 1) {
            return Err(budgets.pulls.retry_after_secs(at));
        }
        if !budgets.pull_bytes.fits(at, source, 0) {
            return Err(budgets.pull_bytes.retry_after_secs(at));
        }
        budgets.pulls.charge(at, source, 1);
        Ok(())
    }

    fn charge_watch_quota(&self, at: u64, source: Source) -> Result<(), u64> {
        let mut budgets = self.0.budgets.lock().unwrap();
        if !budgets.watches.take(at, source, 1) {
            return Err(budgets.watches.retry_after_secs(at));
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum CarrierRoute {
    Put,
    Pull,
    Watch,
}

struct PutHeaders {
    tag: [u8; 32],
    pk: [u8; 32],
    sig: [u8; 64],
    content_len: usize,
}

impl PutHeaders {
    fn parse(headers: &HeaderMap, policy: &CarrierPolicy) -> Result<Self, StatusCode> {
        let tag = parse_hex_header::<32>(headers, HEADER_TAG).ok_or(StatusCode::BAD_REQUEST)?;
        let pk = parse_hex_header::<32>(headers, HEADER_PK).ok_or(StatusCode::BAD_REQUEST)?;
        let sig = parse_hex_header::<64>(headers, HEADER_SIG).ok_or(StatusCode::BAD_REQUEST)?;

        if tag_from_pk(&pk) != tag {
            return Err(StatusCode::FORBIDDEN);
        }
        if VerifyingKey::from_bytes(&pk).is_err() {
            return Err(StatusCode::BAD_REQUEST);
        }

        let content_len = headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok())
            .ok_or(StatusCode::LENGTH_REQUIRED)?;
        if content_len > SF_MAX_PUT_BYTES {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        if !is_valid_bucket(content_len) || (content_len as u64) > policy.tag_bytes {
            return Err(StatusCode::BAD_REQUEST);
        }

        Ok(Self {
            tag,
            pk,
            sig,
            content_len,
        })
    }
}

fn default_pull_limit() -> u32 {
    256
}

#[derive(Deserialize)]
struct PullRequestWire {
    tag: String,
    after: u64,
    #[serde(default = "default_pull_limit")]
    limit: u32,
}

struct PullQuery {
    tag: [u8; 32],
    after: u64,
    limit: u32,
}

impl PullQuery {
    fn parse(body: &[u8]) -> Result<Self, StatusCode> {
        let wire =
            serde_json::from_slice::<PullRequestWire>(body).map_err(|_| StatusCode::BAD_REQUEST)?;
        if wire.limit == 0 || wire.limit > SF_PULL_MAX_LIMIT {
            return Err(StatusCode::BAD_REQUEST);
        }
        let tag = decode_strict_hex::<32>(&wire.tag).ok_or(StatusCode::BAD_REQUEST)?;
        Ok(Self {
            tag,
            after: wire.after,
            limit: wire.limit,
        })
    }
}

struct WatchSet {
    entries: Vec<([u8; 32], u64)>,
    timeout_ms: u64,
}

impl WatchSet {
    fn parse(body: &[u8]) -> Result<Self, StatusCode> {
        let wire =
            serde_json::from_slice::<WatchRequest>(body).map_err(|_| StatusCode::BAD_REQUEST)?;
        if wire.tags.is_empty()
            || wire.tags.len() > SF_WATCH_MAX_TAGS
            || wire.timeout_ms > SF_WATCH_MAX_TIMEOUT_MS
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let mut entries = Vec::with_capacity(wire.tags.len());
        let mut seen = HashSet::with_capacity(wire.tags.len());
        for entry in &wire.tags {
            let tag = decode_strict_hex::<32>(&entry.tag).ok_or(StatusCode::BAD_REQUEST)?;
            if !seen.insert(tag) {
                return Err(StatusCode::BAD_REQUEST);
            }
            entries.push((tag, entry.after));
        }
        Ok(Self {
            entries,
            timeout_ms: wire.timeout_ms,
        })
    }
}

async fn read_limited(
    body: Incoming,
    max_bytes: usize,
    limit_timeout: Duration,
) -> Result<Bytes, ReadError> {
    match timeout(limit_timeout, Limited::new(body, max_bytes).collect()).await {
        Err(_) => Err(ReadError::Timeout),
        Ok(Ok(collected)) => Ok(collected.to_bytes()),
        Ok(Err(err)) => {
            if err.downcast_ref::<http_body_util::LengthLimitError>().is_some() {
                Err(ReadError::TooLarge)
            } else {
                Err(ReadError::Other)
            }
        }
    }
}

fn decode_strict_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    hex::decode(s).ok()?.try_into().ok()
}

fn parse_hex_header<const N: usize>(headers: &HeaderMap, name: &str) -> Option<[u8; N]> {
    decode_strict_hex::<N>(headers.get(name)?.to_str().ok()?)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use ed25519_dalek::SigningKey;

    use super::*;

    #[test]
    fn policy_source_cap_long_window_caps_and_header_parsing() {
        assert_eq!(CarrierPolicy::default().resolved_max_source_bytes(), Some(SF_DISK_DEFAULT / 16));
        assert_eq!(CarrierPolicy { disk: 3_072 << 20, ..Default::default() }.resolved_max_source_bytes(), Some(192 << 20));
        assert_eq!(CarrierPolicy::ram_only_default().resolved_max_source_bytes(), Some(32 << 20));
        assert_eq!(CarrierPolicy { max_source_bytes: Some(0), ..Default::default() }.resolved_max_source_bytes(), None);

        let budgets = CarrierBudgets::new(&CarrierPolicy { sources: 1 << 20, ..Default::default() });
        assert_eq!(budgets.puts.max_sources(), 1 << 20);
        assert_eq!(budgets.put_bytes_day.max_sources(), LONG_WINDOW_MAX_SOURCES);
        assert_eq!(budgets.new_tags.max_sources(), LONG_WINDOW_MAX_SOURCES);

        // PutHeaders precedence: missing -> 400, bad tag -> 403, invalid pk -> 400, missing CL -> 411, >max -> 413, non-bucket -> 400.
        let policy = CarrierPolicy::default();
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let tag = tag_from_pk(&pk);
        let mut h = HeaderMap::new();
        assert_eq!(PutHeaders::parse(&h, &policy).err(), Some(StatusCode::BAD_REQUEST));
        h.insert(HEADER_TAG, hex::encode([0xffu8; 32]).parse().unwrap());
        h.insert(HEADER_PK, hex::encode(pk).parse().unwrap());
        h.insert(HEADER_SIG, hex::encode([0u8; 64]).parse().unwrap());
        assert_eq!(PutHeaders::parse(&h, &policy).err(), Some(StatusCode::FORBIDDEN));
        let bad_pk = (0u8..=u8::MAX).map(|b| [b; 32]).find(|k| VerifyingKey::from_bytes(k).is_err()).unwrap();
        h.insert(HEADER_TAG, hex::encode(tag_from_pk(&bad_pk)).parse().unwrap());
        h.insert(HEADER_PK, hex::encode(bad_pk).parse().unwrap());
        assert_eq!(PutHeaders::parse(&h, &policy).err(), Some(StatusCode::BAD_REQUEST));
        h.insert(HEADER_TAG, hex::encode(tag).parse().unwrap());
        h.insert(HEADER_PK, hex::encode(pk).parse().unwrap());
        assert_eq!(PutHeaders::parse(&h, &policy).err(), Some(StatusCode::LENGTH_REQUIRED));
        h.insert(header::CONTENT_LENGTH, (SF_MAX_PUT_BYTES + 1).to_string().parse().unwrap());
        assert_eq!(PutHeaders::parse(&h, &policy).err(), Some(StatusCode::PAYLOAD_TOO_LARGE));
        h.insert(header::CONTENT_LENGTH, "123".parse().unwrap());
        assert_eq!(PutHeaders::parse(&h, &policy).err(), Some(StatusCode::BAD_REQUEST));
        h.insert(header::CONTENT_LENGTH, SF_BUCKETS[0].to_string().parse().unwrap());
        assert_eq!(PutHeaders::parse(&h, &policy).unwrap().content_len, SF_BUCKETS[0]);

        // PullQuery & WatchSet validation.
        let tag_hex = hex::encode([0xabu8; 32]);
        assert_eq!(PullQuery::parse(format!(r#"{{"tag":"{tag_hex}","after":5}}"#).as_bytes()).unwrap().limit, 256);
        assert_eq!(PullQuery::parse(format!(r#"{{"tag":"{tag_hex}","after":0,"limit":0}}"#).as_bytes()).err(), Some(StatusCode::BAD_REQUEST));
        assert_eq!(WatchSet::parse(br#"{"tags":[],"timeout_ms":0}"#).err(), Some(StatusCode::BAD_REQUEST));
        let dup = format!(r#"{{"tags":[{{"tag":"{tag_hex}","after":0}},{{"tag":"{tag_hex}","after":1}}],"timeout_ms":0}}"#);
        assert_eq!(WatchSet::parse(dup.as_bytes()).err(), Some(StatusCode::BAD_REQUEST));
    }

    async fn start_pull_request(
        service: CarrierService,
        peer: IpAddr,
        body: Vec<u8>,
        duplex_buf: usize,
    ) -> (JoinHandle<Response<Incoming>>, JoinHandle<()>, JoinHandle<()>) {
        use http_body_util::Full;
        use hyper_util::rt::TokioIo;

        let (client_io, server_io) = tokio::io::duplex(duplex_buf);
        let server_task = tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                let service = service.clone();
                async move { service.handle(peer, req).await }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .keep_alive(false)
                .serve_connection(TokioIo::new(server_io), svc)
                .await;
        });

        let (mut sender, conn) =
            hyper::client::conn::http1::handshake::<_, Full<Bytes>>(TokioIo::new(client_io))
                .await
                .unwrap();
        let client_conn = tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .method(Method::POST)
            .uri("/sf/1/pull")
            .header(header::HOST, "localhost")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        let resp_task = tokio::spawn(async move { sender.send_request(req).await.unwrap() });
        (resp_task, client_conn, server_task)
    }

    fn seed_1mib_blob(service: &CarrierService, ikm: [u8; 32]) -> ([u8; 32], Vec<u8>) {
        use lmk_proto::sf::{CarrierKeys, SF_KIND_HELD_INLINE, seal_v1};

        let keys = CarrierKeys::from_ikm(&ikm);
        let wire = seal_v1(
            &keys.tag,
            &keys.outer_aead_key,
            &keys.nonce_key,
            SF_KIND_HELD_INLINE,
            &vec![0x5au8; 512 << 10],
        )
        .unwrap();
        let sha256: [u8; 32] = Sha256::digest(&wire).into();
        service.store().put(&keys.tag, &sha256, &wire, now(), || true).unwrap();
        (keys.tag, wire)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn handle_pull_try_resize_holds_slot_and_releases_on_503() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use lmk_proto::sf::{PullRequest, decode_pull_response};

        let policy = CarrierPolicy {
            ram_only: true,
            requests_at_once: 2,
            bytes_at_once: 2 << 20,
            bytes_at_once_in_all: 4 << 20,
            pulls_per_minute: 10,
            ..CarrierPolicy::ram_only_default()
        };
        let service = CarrierService::open(PathBuf::from("unused"), policy).unwrap();
        let (tag, expected_wire) = seed_1mib_blob(&service, [0xd4; 32]);
        let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 44));

        // 1. Hold 1 of 2 request slots; contender cannot steal slot across try_resize.
        let held = service.0.in_flight.admit(peer, 0).unwrap();
        let read_permits = service.0.read_work.clone().acquire_many_owned(4).await.unwrap();
        let pull_body = serde_json::to_vec(&PullRequest {
            tag: hex::encode(tag),
            after: 0,
            limit: 16,
        })
        .unwrap();
        let (resp_task, client_conn, server_task) =
            start_pull_request(service.clone(), peer, pull_body.clone(), 16 << 10).await;
        while service.in_flight_requests() < 2 {
            tokio::task::yield_now().await;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let steals = Arc::new(AtomicUsize::new(0));
        let contender = tokio::spawn({
            let (gate, stop, steals) = (service.0.in_flight.clone(), stop.clone(), steals.clone());
            async move {
                while !stop.load(Ordering::Relaxed) {
                    if let Some(_adm) = gate.admit(peer, 0) {
                        steals.fetch_add(1, Ordering::SeqCst);
                    }
                    tokio::task::yield_now().await;
                }
            }
        });
        drop(read_permits);
        let resp = resp_task.await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(service.in_flight_bytes() >= (1 << 20));
        stop.store(true, Ordering::SeqCst);
        contender.await.unwrap();
        assert_eq!(steals.load(Ordering::SeqCst), 0);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let (next_seq, has_more, items) = decode_pull_response(&body).unwrap();
        assert_eq!((next_seq, has_more, items.len()), (1, false, 1));
        assert_eq!(items[0].1, expected_wire);
        client_conn.await.unwrap();
        server_task.await.unwrap();
        drop(held);
        assert_eq!((service.in_flight_requests(), service.in_flight_bytes()), (0, 0));

        // 2. If headroom shrinks while waiting on read_work, try_resize returns 503 without leaking.
        let peer2 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55));
        let peer2_src = Source::from_ip(peer2);
        let read_permits = service.0.read_work.clone().acquire_many_owned(4).await.unwrap();
        let (resp_task, client_conn, server_task) =
            start_pull_request(service.clone(), peer2, pull_body, 16 << 10).await;
        while service.0.budgets.lock().unwrap().pulls.fits(now(), peer2_src, 10) {
            tokio::task::yield_now().await;
        }
        let hog = service.0.in_flight.admit(peer2, (1 << 20) + (512 << 10)).unwrap();
        drop(read_permits);
        let resp = resp_task.await.unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let _ = resp.into_body().collect().await.unwrap();
        client_conn.await.unwrap();
        server_task.await.unwrap();
        drop(hog);
        assert_eq!((service.in_flight_requests(), service.in_flight_bytes(), service.0.in_flight.tracked_sources()), (0, 0, 0));
        service.shutdown().await;
    }
}
