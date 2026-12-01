//! In-process test infrastructure: real `lmk-membership` service + `MemoryCarrier` registry, zero TCP/TLS/iroh.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

use ed25519_dalek::SigningKey;
use lmk_carrier::{EnvelopeCarrier, MemoryCarrier};
use lmk_membership::client::{Post, Resolve, ResolvedDirectory};
use lmk_membership::service::{Policy, Route, Service as Membership};
use lmk_membership::store::Store;
use lmk_proto::Bytes;
use lmk_proto::directory::Directory;
use lmk_proto::group::{Carrier, PROTOCOL, Service, Settings, UPDATE};

use crate::{CarrierFactory, Config};

#[allow(dead_code)]
pub(crate) struct TestNet {
    pub domain: String,
    pub service: Service,
    pub membership: Membership,
    pub carrier: MemoryCarrier,
    pub carriers: Arc<Mutex<HashMap<String, MemoryCarrier>>>,
    pub directories: Arc<Mutex<HashMap<String, Directory>>>,
    _dir: tempfile::TempDir,
}

impl TestNet {
    pub fn new() -> Self {
        Self::with_domain("relay.test.example")
    }

    pub fn with_domain(domain: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::initialize(&dir.path().join("membership")).unwrap();
        let public = store.key().verifying_key().to_bytes();
        let membership = Membership::new(store, unlimited());
        let carrier = MemoryCarrier::new();
        let default_url = format!("https://{domain}");
        let mut carriers_map = HashMap::new();
        carriers_map.insert(default_url.clone(), carrier.clone());
        let mut dirs = HashMap::new();
        dirs.insert(domain.to_owned(), Directory { key: public, carriers: vec![default_url] });
        TestNet {
            domain: domain.to_owned(),
            service: Service::Serve { key: Bytes(public.to_vec()), domain: domain.to_owned(), rest: Default::default() },
            membership,
            carrier,
            carriers: Arc::new(Mutex::new(carriers_map)),
            directories: Arc::new(Mutex::new(dirs)),
            _dir: dir,
        }
    }

    #[allow(dead_code)]
    pub fn add_carrier(&self, url: &str) -> MemoryCarrier {
        let c = MemoryCarrier::new();
        self.carriers.lock().unwrap().insert(url.to_owned(), c.clone());
        c
    }

    pub fn post(&self) -> Post {
        let membership = self.membership.clone();
        Arc::new(move |_, route, body| {
            let membership = membership.clone();
            Box::pin(async move {
                let Some(parsed) = Route::parse(route) else {
                    return Err(lmk_membership::Unsupported("test".into()).into());
                };
                let admission = membership
                    .admit(IpAddr::V4(Ipv4Addr::LOCALHOST), parsed, body.len())
                    .ok_or_else(|| anyhow::anyhow!("service unavailable"))?;
                membership.post(parsed, &admission, &body).await
            })
        })
    }

    pub fn resolve(&self) -> Resolve {
        let directories = self.directories.clone();
        Arc::new(move |domain| {
            let found = directories.lock().unwrap().get(&domain).cloned();
            Box::pin(async move {
                found
                    .map(ResolvedDirectory::live)
                    .ok_or_else(|| anyhow::anyhow!("no directory for {domain}"))
            })
        })
    }

    pub fn carrier_factory(&self) -> CarrierFactory {
        let carriers = self.carriers.clone();
        Arc::new(move |url: &str| {
            let found = carriers.lock().unwrap().get(url).cloned();
            match found {
                Some(c) => Ok(Arc::new(c) as Arc<dyn EnvelopeCarrier>),
                None => anyhow::bail!("no test carrier registered for {url}"),
            }
        })
    }

    pub fn config(&self, device_seed: u8) -> Config {
        Config {
            home: self.domain.clone(),
            post: self.post(),
            resolve: self.resolve(),
            carriers: self.carrier_factory(),
            device: SigningKey::from_bytes(&[device_seed; 32]),
        }
    }

    pub fn settings(&self) -> Settings {
        Settings {
            protocol: PROTOCOL,
            carry: 7,
            update: UPDATE,
            membership: self.service.clone(),
            carrier: Some(Carrier::Directory),
            admins: vec![],
            admitted: vec![],
            subgroup: None,
        }
    }
}

fn unlimited() -> Policy {
    let big = 1 << 40;
    Policy {
        appends_per_minute: u32::MAX,
        append_bytes_per_day: big,
        reads_per_minute: u32::MAX,
        read_bytes_per_minute: big,
        new_logs_per_day: big,
        requests_at_once: 1 << 20,
        bytes_at_once: big,
        bytes_at_once_in_all: big,
        ..Policy::default()
    }
}
