//! Fresh-process verification that ACME startup rejects a pre-installed non-PQ
//! default `CryptoProvider` (`ring`) instead of silently falling back to classical TLS.

#[tokio::test]
async fn acme_startup_rejects_preinstalled_ring_default_provider() {
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("fresh test process must allow installing ring default provider");

    let dir = tempfile::tempdir().unwrap();
    let err = lmk_serve::check_acme_tls_init("localhost", None, dir.path().join("acme"))
        .expect_err("ACME init must fail when process default provider lacks X25519MLKEM768");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("X25519MLKEM768"),
        "error must explain missing X25519MLKEM768 preference, got: {msg}"
    );
}
