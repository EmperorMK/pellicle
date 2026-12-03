//! Post-quantum hardened rustls defaults shared by every TLS endpoint.
//!
//! The provider prefers the ML-KEM-768 hybrid key exchange and drops
//! AES-128-GCM suites, which only give 64-bit post-quantum strength.

use std::sync::Once;

use rustls::crypto::CryptoProvider;

fn hardened_provider() -> CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    // Prefer the ML-KEM-768 hybrid; keep X25519/P-256 for peers without it.
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        rustls::crypto::aws_lc_rs::kx_group::X25519,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
    ];
    // AES-128 gives only 64-bit post-quantum strength under Grover's algorithm.
    provider.cipher_suites.retain(|suite| {
        !matches!(
            suite.suite(),
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
                | rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                | rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        )
    });
    provider
}

/// Install the PQ-hardened provider as the process default (idempotent).
///
/// Every rustls config in the workspace is built through `Config::builder()`,
/// which uses this default.
pub fn install_pq_provider() {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        let _ = hardened_provider().install_default();
    });
}
