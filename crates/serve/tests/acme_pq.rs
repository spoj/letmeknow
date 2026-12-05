//! Fresh-process offline verification that ACME server initialization installs rustls's
//! post-quantum `aws-lc-rs` default provider before `tokio-rustls-acme` constructs its bare
//! `ClientConfig::builder()` and `AcmeAcceptor` (`ServerConfig::builder()`).

#[tokio::test]
async fn acme_startup_installs_pq_default_provider_and_constructs_acceptor_offline() {
    let dir = tempfile::tempdir().unwrap();
    // Run inside an active Tokio runtime without ever polling `AcmeState::next()` (no network I/O).
    lmk_serve::check_acme_tls_init("localhost", None, dir.path().join("acme-1")).unwrap();
    let active = rustls::crypto::CryptoProvider::get_default()
        .expect("ACME init must install process-default CryptoProvider");
    assert_eq!(
        active.kx_groups.first().map(|g| g.name()),
        Some(rustls::NamedGroup::X25519MLKEM768),
    );

    // Must be idempotent across repeated server starts in the same process.
    lmk_serve::check_acme_tls_init("localhost", Some("ops@example.com"), dir.path().join("acme-2"))
        .unwrap();
}
