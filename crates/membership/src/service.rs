//! Bounded membership work. Only capabilities cross the service request boundary.

use std::{net::IpAddr, sync::{Arc, Mutex}, time::Duration};

use anyhow::{Result, ensure};
use ed25519_dalek::Signer;
use lmk_proto::{Bytes, clock::now, membership::{Answer, Append, Appended, Expiry, Heads, Known, Moved, Page, Read, Refusal, expiry_message, refusal_message}};
use n0_future::task::AbortOnDropHandle;
use serde::{Serialize, de::DeserializeOwned};
use tokio::{sync::Semaphore, time::timeout};

pub use crate::quota::Admission;
use crate::{
    Expired, Refused,
    quota::{InFlightGate, Quota, Source, sources},
    store::{DAY_MS, DISK_BYTES, Log, Store},
};

/// How long a request waits for a slot of `Policy::db_work` before it is refused as busy. Work that started runs to its end: a
/// refusal tells the client the work was not done.
const DB_WAIT: Duration = Duration::from_secs(2);
const MINUTE: u64 = 60_000;
/// Cap long-window (24h) quota tracked sources to bound worst-case RAM on 1 GB VPS hosts.
const LONG_WINDOW_MAX_SOURCES: usize = 65_536;

#[derive(Clone, Debug)]
pub struct Policy {
    pub retention_days: u64,
    pub disk: u64,
    /// Per address from here down.
    pub appends_per_minute: u32,
    pub append_bytes_per_day: u64,
    pub reads_per_minute: u32,
    pub read_bytes_per_minute: u64,
    pub new_logs_per_day: u64,
    /// Per source: an IPv4 address, a /64, and a /48 at `WIDE` times as many.
    pub requests_at_once: usize,
    /// In-flight bytes across request bodies as received and response answers as streamed.
    pub bytes_at_once: u64,
    /// Over all addresses.
    pub bytes_at_once_in_all: u64,
    /// Requests that work on the database at once.
    pub db_work: usize,
    /// Sources each quota tracks at once: a source past them is refused, so a flood of addresses cannot grow memory.
    pub sources: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            appends_per_minute: 600, retention_days: 7, disk: DISK_BYTES,
            append_bytes_per_day: 256 << 20, reads_per_minute: 600, read_bytes_per_minute: 64 << 20,
            new_logs_per_day: 2_000,
            requests_at_once: 8, bytes_at_once: 16 << 20, bytes_at_once_in_all: 256 << 20,
            db_work: 4, sources: 1 << 20,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Route { Append, Read, Heads }

impl Route {
    pub fn parse(path: &str) -> Option<Self> {
        match path {
            "/membership/6/append" => Some(Self::Append),
            "/membership/6/read" => Some(Self::Read),
            "/membership/6/heads" => Some(Self::Heads),
            _ => None,
        }
    }
}

#[derive(Clone)]
pub struct Service(Arc<Inner>);

struct Inner {
    store: Store,
    policy: Policy,
    budgets: Mutex<Budgets>,
    in_flight: InFlightGate,
    work: Arc<Semaphore>,
    expiry: Mutex<Option<AbortOnDropHandle<()>>>,
}

struct Budgets {
    appends: Quota,
    append_bytes: Quota,
    reads: Quota,
    read_bytes: Quota,
    new_logs: Quota,
}

impl Budgets {
    fn new(policy: &Policy) -> Self {
        let long_sources = policy.sources.min(LONG_WINDOW_MAX_SOURCES);
        Self {
            appends: Quota::new(MINUTE, policy.appends_per_minute.into(), policy.sources),
            append_bytes: Quota::new(DAY_MS, policy.append_bytes_per_day, long_sources),
            reads: Quota::new(MINUTE, policy.reads_per_minute.into(), policy.sources),
            read_bytes: Quota::new(MINUTE, policy.read_bytes_per_minute, policy.sources),
            new_logs: Quota::new(DAY_MS, policy.new_logs_per_day, long_sources),
        }
    }
}

impl std::fmt::Debug for Service {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("Service") }
}

impl Service {
    pub fn new(mut store: Store, policy: Policy) -> Self {
        store.disk = policy.disk;
        while store.expire(now().saturating_sub(policy.retention_days * DAY_MS)).unwrap_or_else(|_| {
            tracing::warn!("membership expiry deferred");
            false
        }) {}
        let in_flight = InFlightGate::new(policy.requests_at_once, policy.bytes_at_once, policy.bytes_at_once_in_all);
        let service = Self(Arc::new(Inner {
            store, budgets: Mutex::new(Budgets::new(&policy)), in_flight,
            work: Arc::new(Semaphore::new(policy.db_work)), expiry: Mutex::default(), policy,
        }));
        let weak = Arc::downgrade(&service.0);
        let expiry = n0_future::task::spawn(async move {
            let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + Duration::from_secs(60), Duration::from_secs(60));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let Some(inner) = weak.upgrade() else { return };
                let service = Service(inner);
                while service.expire().await {}
            }
        });
        *service.0.expiry.lock().unwrap() = Some(AbortOnDropHandle::new(expiry));
        service
    }

    async fn work<T: Send + 'static>(&self, f: impl FnOnce(&Inner) -> Result<T> + Send + 'static) -> Result<T> {
        let permit = timeout(DB_WAIT, self.0.work.clone().acquire_owned()).await.map_err(|_| Refused(Refusal::Busy))??;
        let inner = self.0.clone();
        tokio::task::spawn_blocking(move || { let _permit = permit; f(&inner) }).await?
    }

    /// One pass of expiry, as `Store::expire` runs it; whether more is left.
    pub async fn expire(&self) -> bool {
        let before = now().saturating_sub(self.0.policy.retention_days * DAY_MS);
        match self.work(move |inner| inner.store.expire(before)).await {
            Ok(more) => more,
            Err(_) => {
                tracing::warn!("membership expiry deferred");
                false
            }
        }
    }

    /// Aborts the background expiry task and runs a final truncating SQLite WAL checkpoint.
    pub async fn shutdown(&self) {
        self.0.expiry.lock().unwrap().take();
        let inner = self.0.clone();
        match tokio::task::spawn_blocking(move || inner.store.checkpoint()).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => tracing::warn!("membership shutdown checkpoint failed: {err}"),
            Err(err) => tracing::warn!("membership shutdown checkpoint panicked: {err}"),
        }
    }

    /// Counts a request from `from` to `route` in flight, reserving `bytes` initially, unless that is
    /// more than the service or one of its sources has room for.
    pub fn admit(&self, from: IpAddr, _route: Route, bytes: usize) -> Option<Admission> {
        self.0.in_flight.admit(from, bytes as u64)
    }

    /// Checks whether `from` still has Plane 1 rate budget available for `route` before reading a request body.
    pub fn fits(&self, from: IpAddr, route: Route) -> bool {
        let at = now();
        let sources = sources(from);
        let mut budgets = self.0.budgets.lock().unwrap();
        match route {
            Route::Append => budgets.appends.fits(at, &sources, 1),
            Route::Read | Route::Heads => {
                budgets.reads.fits(at, &sources, 1) && budgets.read_bytes.fits(at, &sources, 0)
            }
        }
    }

    /// Charges one request against `from`'s Plane 1 rate quota when reading the request body
    /// fails (timeout, stall, oversized, or transport error) before reaching [`Self::post`].
    pub fn charge_aborted(&self, from: IpAddr, route: Route) {
        let at = now();
        let sources = sources(from);
        let mut budgets = self.0.budgets.lock().unwrap();
        match route {
            Route::Append => budgets.appends.charge(at, &sources, 1),
            Route::Read | Route::Heads => budgets.reads.charge(at, &sources, 1),
        }
    }

    /// Answers one request on the HTTPS routes: the body is the route's, and the answer is an `Answer` as JSON. An error
    /// is the service's own failure, which is no answer.
    pub async fn post(&self, route: Route, admission: &Admission, body: &[u8]) -> Result<Vec<u8>> {
        let sources = admission.sources();
        let at = now();
        let answer = match route {
            Route::Append => self.answer(body, self.append(sources, at, body).await),
            Route::Read => self.answer(body, self.read(sources, at, body).await),
            Route::Heads => self.answer(body, self.heads(sources, at, body).await),
        }?;
        if !matches!(route, Route::Append) {
            self.0.budgets.lock().unwrap().read_bytes.charge(at, sources, answer.len() as u64);
        }
        Ok(answer)
    }

    async fn append(&self, sources: &[(Source, u64)], at: u64, body: &[u8]) -> Result<Appended> {
        let Append { capability, entries } = decode(body)?;
        let log = self.0.store.log(&capability);
        let bytes: u64 = entries.iter().map(|e| e.0.len() as u64).sum();
        {
            let mut budgets = self.0.budgets.lock().unwrap();
            ensure!(budgets.appends.take(at, sources, 1) && budgets.append_bytes.take(at, sources, bytes), Refused(Refusal::Rate));
        }
        let sources = sources.to_vec();
        // A log that starts is charged in the work, which goes on once its request is gone, and before its append, so that
        // no append holds the budgets.
        self.work(move |inner| {
            if !inner.store.records(&log)? {
                ensure!(inner.budgets.lock().unwrap().new_logs.take(at, &sources, 1), Refused(Refusal::Rate));
            }
            inner.store.append(&log, &entries)
        }).await
    }

    async fn read(&self, sources: &[(Source, u64)], at: u64, body: &[u8]) -> Result<Page> {
        let Read { capability, after } = decode(body)?;
        let log = self.0.store.log(&capability);
        {
            let mut budgets = self.0.budgets.lock().unwrap();
            ensure!(budgets.reads.take(at, sources, 1) && budgets.read_bytes.fits(at, sources, 0), Refused(Refusal::Rate));
        }
        self.work(move |inner| inner.store.read(&log, after)).await
    }

    async fn heads(&self, sources: &[(Source, u64)], at: u64, body: &[u8]) -> Result<Moved> {
        let Heads { logs } = decode(body)?;
        let logs: Vec<(Log, u64)> = logs.iter().map(|Known(capability, length)| (self.0.store.log(capability), *length)).collect();
        {
            let mut budgets = self.0.budgets.lock().unwrap();
            ensure!(budgets.reads.take(at, sources, 1) && budgets.read_bytes.fits(at, sources, 0), Refused(Refusal::Rate));
        }
        let (heads, gone) = self.work(move |inner| inner.store.moved(&logs)).await?;
        let expired = gone.iter().map(|log_ref| Expiry { log_ref: *log_ref, sig: self.expiry(log_ref) }).collect();
        Ok(Moved { heads, expired })
    }

    fn expiry(&self, log_ref: &[u8; 32]) -> Bytes {
        Bytes(self.0.store.key().sign(&expiry_message(log_ref)).to_bytes().to_vec())
    }

    fn answer<T: Serialize>(&self, body: &[u8], result: Result<T>) -> Result<Vec<u8>> {
        let answer = match result {
            Ok(value) => Answer::Ok(value),
            Err(error) => {
                if let Some(Expired(log_ref)) = error.downcast_ref::<Expired>() {
                    Answer::Expired { sig: self.expiry(log_ref) }
                } else {
                    let Some(&Refused(refusal)) = error.downcast_ref::<Refused>() else { return Err(error) };
                    let sig = self.0.store.key().sign(&refusal_message(refusal, body));
                    Answer::Refused { refusal, sig: Bytes(sig.to_bytes().to_vec()) }
                }
            }
        };
        Ok(serde_json::to_vec(&answer)?)
    }
}

fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T> {
    serde_json::from_slice(body).map_err(|_| Refused(Refusal::Policy).into())
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use lmk_proto::membership::MAX_BODY;

    use super::*;
    use crate::quota::WIDE;

    fn service(policy: Policy) -> (tempfile::TempDir, Service) {
        let dir = tempfile::tempdir().unwrap();
        let service = Service::new(Store::initialize(&dir.path().join("state")).unwrap(), policy);
        service.0.expiry.lock().unwrap().take();
        (dir, service)
    }

    #[tokio::test]
    async fn requests_at_once_are_counted_per_source() {
        let (_dir, service) = service(Policy { requests_at_once: 1, ..Policy::default() });
        let admit = |from: &str| service.admit(from.parse().unwrap(), Route::Heads, 0);
        let held = admit("192.0.2.1").unwrap();
        assert!(admit("192.0.2.1").is_none());
        assert!(admit("::ffff:192.0.2.1").is_none(), "a mapped address counts as its IPv4 address");
        assert!(admit("192.0.2.2").is_some());
        drop(held);
        assert!(admit("192.0.2.1").is_some());
        let wide: Vec<_> = (0..WIDE).map(|i| admit(&format!("2001:db8:0:{i:x}::1")).unwrap()).collect();
        assert!(admit(&format!("2001:db8:0:{WIDE:x}::1")).is_none());
        assert!(admit("2001:db9::1").is_some());
        drop(wide);
    }

    #[tokio::test]
    async fn bytes_in_flight_are_bounded_per_source_until_the_answer_is_dropped() {
        let (_dir, service) = service(Policy::default());
        let one: IpAddr = "192.0.2.1".parse().unwrap();
        let mut held: Vec<_> = (0..4).map(|_| service.admit(one, Route::Append, MAX_BODY).unwrap()).collect();
        assert!(service.admit(one, Route::Append, MAX_BODY).is_none());
        assert!(service.admit("192.0.2.2".parse().unwrap(), Route::Append, MAX_BODY).is_some());
        held[3].keep(100);
        let mut extra = service.admit(one, Route::Read, 100).unwrap();
        assert!(extra.try_resize(MAX_BODY as u64).is_err());
        held[0].keep(0);
        extra.try_resize(MAX_BODY as u64).unwrap();
        drop((held, extra));
    }

    #[tokio::test]
    async fn bytes_in_flight_are_bounded_in_all() {
        let (_dir, service) = service(Policy::default());
        let per = MAX_BODY as u64;
        let admit = |i: u64| service.admit(IpAddr::from(Ipv4Addr::from(i as u32)), Route::Append, MAX_BODY);
        let mut held: Vec<_> = (0..Policy::default().bytes_at_once_in_all / per).map(|i| admit(i).unwrap()).collect();
        assert!(admit(1 << 20).is_none());
        held.pop();
        assert!(admit(1 << 20).is_some());
    }

    #[tokio::test]
    async fn refused_reads_track_no_sources_past_capacity() {
        lmk_proto::clock::set(|| 0);
        let (_dir, service) = service(Policy {
            sources: 2,
            read_bytes_per_minute: 1,
            ..Policy::default()
        });
        let post = async |route: Route, from: &str, body: &[u8]| {
            let admission = service.admit(from.parse().unwrap(), route, body.len()).unwrap();
            service.post(route, &admission, body).await.unwrap()
        };
        let read = async |from: &str, body: &[u8]| -> Answer<Page> {
            serde_json::from_slice(&post(Route::Read, from, body).await).unwrap()
        };
        assert!(matches!(read("2001:db8:0:1::1", b"{}").await, Answer::Refused { refusal: Refusal::Policy, .. }));
        let valid = serde_json::to_vec(&Read { capability: [1; 32], after: 0 }).unwrap();
        assert!(matches!(read("2001:db8:0:2::1", &valid).await, Answer::Refused { refusal: Refusal::Rate, .. }));
        assert!(matches!(read("2001:db8:0:2::1", &valid).await, Answer::Refused { refusal: Refusal::Rate, .. }));
        let heads = serde_json::to_vec(&Heads { logs: vec![] }).unwrap();
        for i in 1..=10 {
            let answer: Answer<Moved> = serde_json::from_slice(&post(Route::Heads, &format!("192.0.2.{i}"), &heads).await).unwrap();
            assert!(matches!(answer, Answer::Refused { refusal: Refusal::Rate, .. }));
        }
        let budgets = service.0.budgets.lock().unwrap();
        let tracked = sources("2001:db8:0:1::1".parse().unwrap());
        assert_eq!((budgets.read_bytes.spent().len(), budgets.read_bytes.nets().values().sum::<u64>()), (2, 1));
        assert!(budgets.read_bytes.spent()[&tracked[1].0] > budgets.read_bytes.spent()[&tracked[0].0]);
        assert!(budgets.read_bytes.overflow() > 0);
    }

    #[tokio::test]
    async fn service_admission_keep_clamps_oversized_answers() {
        let (_dir, service) = service(Policy::default());
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let mut held = service.admit(ip, Route::Append, 64).unwrap();
        let reserved = held.bytes();
        held.keep(MAX_BODY * 4);
        assert_eq!(held.bytes(), reserved);
        assert_eq!(service.0.in_flight.in_flight_bytes(), reserved);
        drop(held);
        assert_eq!(service.0.in_flight.in_flight_bytes(), 0);
        assert_eq!(service.0.in_flight.in_flight_requests(), 0);
        assert_eq!(service.0.in_flight.tracked_sources(), 0);
    }

    #[tokio::test]
    async fn running_db_work_is_not_cut_off() {
        let (_dir, service) = service(Policy::default());
        let (release, wait) = std::sync::mpsc::channel();
        let running = tokio::spawn({
            let service = service.clone();
            async move { service.work(move |_| { wait.recv().unwrap(); Ok(()) }).await }
        });
        tokio::time::sleep(DB_WAIT + Duration::from_millis(500)).await;
        release.send(()).unwrap();
        running.await.unwrap().unwrap();
        drop(service);
    }

    #[tokio::test]
    async fn concurrent_appends_share_the_new_log_budget() {
        let (_dir, service) = service(Policy { new_logs_per_day: 1, db_work: 1, ..Policy::default() });
        let sources = sources("192.0.2.1".parse().unwrap());
        let body = |capability| serde_json::to_vec(&Append { capability: [capability; 32], entries: vec![Bytes(vec![1])] }).unwrap();
        let (one, two) = (body(1), body(2));
        let held = service.0.work.acquire().await.unwrap();
        let first = service.append(&sources, 0, &one);
        let second = service.append(&sources, 0, &two);
        tokio::pin!(first, second);
        tokio::select! {
            biased;
            _ = &mut first => panic!("work started without a slot"),
            _ = &mut second => panic!("work started without a slot"),
            () = std::future::ready(()) => {}
        }
        drop(held);
        let (first, second) = tokio::join!(first, second);
        first.unwrap();
        assert_eq!(second.unwrap_err().downcast::<Refused>().unwrap().0, Refusal::Rate);
        assert!(!service.0.store.records(&service.0.store.log(&[2; 32])).unwrap());
    }

    #[test]
    fn cancelled_appends_charge_the_new_log_budget() {
        tokio::runtime::Builder::new_current_thread().enable_all().max_blocking_threads(1).build().unwrap().block_on(async {
            let (_dir, service) = service(Policy { new_logs_per_day: 1, db_work: 1, ..Policy::default() });
            let sources = sources("192.0.2.1".parse().unwrap());
            let body = |capability| serde_json::to_vec(&Append { capability: [capability; 32], entries: vec![Bytes(vec![1])] }).unwrap();
            let (entered, inside) = tokio::sync::oneshot::channel();
            let (release, wait) = std::sync::mpsc::channel();
            let blocker = tokio::task::spawn_blocking(move || { entered.send(()).unwrap(); wait.recv().unwrap(); });
            inside.await.unwrap();
            let one = body(1);
            tokio::select! {
                biased;
                _ = service.append(&sources, 0, &one) => panic!("the blocking thread is occupied"),
                () = std::future::ready(()) => {}
            }
            assert_eq!(service.0.work.available_permits(), 0);
            release.send(()).unwrap();
            blocker.await.unwrap();
            drop(service.0.work.acquire().await.unwrap());
            assert!(service.0.store.records(&service.0.store.log(&[1; 32])).unwrap());
            assert_eq!(service.append(&sources, 0, &body(2)).await.unwrap_err().downcast::<Refused>().unwrap().0, Refusal::Rate);
        });
    }

    #[tokio::test]
    async fn blocking_work_is_bounded_and_cancellation_does_not_free_running_slots() {
        let (_dir, service) = service(Policy::default());
        let mut jobs = Vec::new();
        let mut releases = Vec::new();
        for _ in 0..Policy::default().db_work {
            let (entered, inside) = tokio::sync::oneshot::channel();
            let (release, wait) = std::sync::mpsc::channel();
            let service = service.clone();
            jobs.push(tokio::spawn(async move { service.work(move |_| { entered.send(()).unwrap(); wait.recv().unwrap(); Ok(()) }).await }));
            inside.await.unwrap();
            releases.push(release);
        }
        assert_eq!(service.work(|_| Ok(())).await.unwrap_err().downcast::<Refused>().unwrap().0, Refusal::Busy);
        for job in &jobs { job.abort(); }
        for job in jobs { assert!(job.await.unwrap_err().is_cancelled()); }
        assert_eq!(service.0.work.available_permits(), 0);
        for release in releases { release.send(()).unwrap(); }
        let all = service.0.work.acquire_many(Policy::default().db_work as u32).await.unwrap();
        drop(all);
        drop(service);
    }

    #[test]
    fn long_window_quotas_are_capped_at_65536() {
        let budgets = Budgets::new(&Policy {
            sources: 1 << 20,
            ..Policy::default()
        });
        assert_eq!(budgets.appends.max_sources(), 1 << 20);
        assert_eq!(budgets.reads.max_sources(), 1 << 20);
        assert_eq!(budgets.read_bytes.max_sources(), 1 << 20);
        assert_eq!(budgets.append_bytes.max_sources(), LONG_WINDOW_MAX_SOURCES);
        assert_eq!(budgets.new_logs.max_sources(), LONG_WINDOW_MAX_SOURCES);

        let small = Budgets::new(&Policy {
            sources: 1_000,
            ..Policy::default()
        });
        assert_eq!(small.append_bytes.max_sources(), 1_000);
        assert_eq!(small.new_logs.max_sources(), 1_000);
    }

    #[tokio::test]
    async fn concurrent_reads_do_not_over_reserve_while_queued_for_db() {
        let (_dir, service) = service(Policy {
            db_work: 1,
            // Tighter than 4 * MAX_BODY (16 MiB) and even tighter than 4 * actual_answer (~4 KiB)
            // when all 4 were held at once, yet all 4 concurrent reads queue on db_work=1 and
            // succeed cleanly without reserving 4 MiB each up front.
            bytes_at_once: 2 << 10,
            bytes_at_once_in_all: 3 << 10,
            ..Policy::default()
        });
        let cap = [7u8; 32];
        let append_body = serde_json::to_vec(&Append {
            capability: cap,
            entries: vec![Bytes(vec![0xab; 512])],
        }).unwrap();
        let append_adm = service.admit("192.0.2.100".parse().unwrap(), Route::Append, append_body.len()).unwrap();
        let Answer::Ok(_) = serde_json::from_slice::<Answer<Appended>>(&service.post(Route::Append, &append_adm, &append_body).await.unwrap()).unwrap() else {
            panic!("seed append failed");
        };
        drop(append_adm);

        let read_body = serde_json::to_vec(&Read { capability: cap, after: 0 }).unwrap();
        let permit = service.0.work.acquire().await.unwrap();

        let mut tasks = Vec::new();
        for i in 1..=4u8 {
            let service = service.clone();
            let body = read_body.clone();
            tasks.push(tokio::spawn(async move {
                let ip = IpAddr::from(Ipv4Addr::new(192, 0, 2, i));
                let mut admission = service.admit(ip, Route::Read, body.len()).expect("small read body must admit");
                let answer = service.post(Route::Read, &admission, &body).await.unwrap();
                admission.try_resize(answer.len() as u64).unwrap();
                let parsed: Answer<Page> = serde_json::from_slice(&answer).unwrap();
                assert!(matches!(parsed, Answer::Ok(page) if page.entries.len() == 1));
                drop(admission);
            }));
        }

        // Wait until all 4 admissions are live and queued on `db_work = 1`.
        while service.0.in_flight.in_flight_requests() < 4 {
            tokio::task::yield_now().await;
        }
        assert_eq!(service.0.in_flight.in_flight_bytes(), (4 * read_body.len()) as u64);

        drop(permit);
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(service.0.in_flight.in_flight_requests(), 0);
        assert_eq!(service.0.in_flight.in_flight_bytes(), 0);
    }

    #[tokio::test]
    async fn charge_aborted_debits_reads_and_appends_quotas() {
        lmk_proto::clock::set(|| 0);
        let (_dir, service) = service(Policy {
            reads_per_minute: 2,
            appends_per_minute: 1,
            ..Policy::default()
        });
        let ip: IpAddr = "192.0.2.50".parse().unwrap();
        service.charge_aborted(ip, Route::Read);
        service.charge_aborted(ip, Route::Heads);
        service.charge_aborted(ip, Route::Append);

        let read_body = serde_json::to_vec(&Read { capability: [1; 32], after: 0 }).unwrap();
        let read_adm = service.admit(ip, Route::Read, read_body.len()).unwrap();
        let read_ans: Answer<Page> = serde_json::from_slice(&service.post(Route::Read, &read_adm, &read_body).await.unwrap()).unwrap();
        assert!(matches!(read_ans, Answer::Refused { refusal: Refusal::Rate, .. }));

        let append_body = serde_json::to_vec(&Append { capability: [1; 32], entries: vec![Bytes(vec![1])] }).unwrap();
        let append_adm = service.admit(ip, Route::Append, append_body.len()).unwrap();
        let append_ans: Answer<Appended> = serde_json::from_slice(&service.post(Route::Append, &append_adm, &append_body).await.unwrap()).unwrap();
        assert!(matches!(append_ans, Answer::Refused { refusal: Refusal::Rate, .. }));
    }
}
