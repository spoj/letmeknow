use lmk_membership::store::Store;
use lmk_proto::group::Service;
use lmk_serve::{Certificate, ServeConfig};

#[test]
fn offline_initialization_emits_only_the_durable_public_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state");
    let config = ServeConfig::new("relay.example", &path);
    assert!(config.service().is_err());
    assert!(!path.exists());
    let public = config.initialize().unwrap();
    assert_eq!(config.service().unwrap(), public);
    let Service::Serve { key, domain, .. } = public else {
        panic!("expected serve")
    };
    assert_eq!(domain, "relay.example");
    let store = Store::open(&path).unwrap();
    assert_eq!(key.0, store.key().verifying_key().as_bytes());
    assert!(config.initialize().is_err());
    assert_eq!(
        std::fs::read(path.join("membership.key")).unwrap(),
        store.key().to_bytes()
    );
    drop(store);
}

#[test]
fn refused_domain_leaves_no_state_behind() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state");
    assert!(ServeConfig::new("https://relay.example", &path)
        .initialize()
        .is_err());
    assert!(!path.exists());
    ServeConfig::new("relay.example", &path)
        .initialize()
        .unwrap();
}

#[test]
fn initialize_rejects_disabled_membership_role() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state");
    let mut config = ServeConfig::new("relay.example", &path);
    config.membership = None;
    assert!(config.initialize().is_err());
    assert!(config.service().is_err());
    assert!(!path.exists());
}

#[tokio::test]
async fn restart_rejects_missing_store_before_certificates_or_listeners() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state");
    let mut config = ServeConfig::new("localhost", &path);
    config.initialize().unwrap();
    std::fs::remove_file(path.join("membership.db")).unwrap();
    config.certificate = Certificate::Files {
        chain: path.join("nonexistent-cert"),
        key: path.join("nonexistent-key"),
    };
    let error = lmk_serve::serve(config).await.unwrap_err();
    assert!(error.to_string().contains("unable to open database"));
    assert!(!path.join("membership.db").exists());
    assert!(!path.join("carrier.db").exists());
    assert!(!path.join("acme").exists());
}

#[test]
fn advertised_carriers_follows_single_carrier_rules() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state");

    // Default dual-plane: advertises own https://<domain>.
    let mut cfg = ServeConfig::new("relay.example", &path);
    assert_eq!(
        cfg.advertised_carriers().unwrap(),
        vec!["https://relay.example".to_owned()]
    );

    // Explicit advertise_carrier overrides default even when carrier role is disabled.
    cfg.carrier = None;
    assert!(cfg.advertised_carriers().unwrap().is_empty());

    cfg.advertise_carrier = Some("https://box.example".to_owned());
    assert_eq!(
        cfg.advertised_carriers().unwrap(),
        vec!["https://box.example".to_owned()]
    );

    // Invalid URL is rejected.
    cfg.advertise_carrier = Some("https://box.example/sf/1".to_owned());
    assert!(cfg.advertised_carriers().is_err());
}
