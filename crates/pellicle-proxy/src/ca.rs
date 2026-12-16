use anyhow::{Context, Result};
use lru::LruCache;
use pellicle_core::tls::install_pq_provider;
use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    NameConstraints,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::io::BufReader;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use time::{Duration as TimeDuration, OffsetDateTime};
use zeroize::Zeroizing;

pub struct CertificateAuthority {
    ca_cert_pem: String,
    ca_key_pem: Zeroizing<String>,
    issuer: Issuer<'static, KeyPair>,
    ca_der: CertificateDer<'static>,
    leaf_cache: Mutex<LruCache<String, Arc<rustls::ServerConfig>>>,
    /// Timestamps of recent leaf mints (cache misses). The cache is
    /// bounded, but without a mint rate limit an attacker cycling
    /// hostnames could evict useful leaves and burn CPU on key
    /// generation forever; cycling now hits this limit instead.
    mint_log: Mutex<VecDeque<Instant>>,
}

/// Max new leaf certificates minted per minute, across all hosts.
/// Cached hosts are unaffected.
pub const MAX_LEAF_MINTS_PER_MINUTE: usize = 120;
/// Bounded leaf cache size.
pub const LEAF_CACHE_CAPACITY: usize = 512;

impl CertificateAuthority {
    pub fn generate() -> Result<Self> {
        install_pq_provider();
        let mut params = CertificateParams::default();
        // Path length zero: this root may only sign end-entity leaf
        // certificates, never another CA. Validity is explicit
        // (five years, backdated an hour for clock skew) instead of
        // rcgen's effectively unbounded default.
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        let now = OffsetDateTime::now_utc();
        params.not_before = now - TimeDuration::hours(1);
        params.not_after = now + TimeDuration::days(5 * 365);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        // Extended key usage restricts the whole chain to TLS server
        // authentication: a leaked CA key cannot mint code-signing,
        // email, or client certificates that verifiers accept.
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        // Name constraints permit exactly the name types a MITM leaf
        // needs (any DNS name, any IP) and exclude every other name
        // type (email, URI, directory name). Narrowing to specific
        // pinned hosts is not feasible at CA creation time, because
        // pins are registered afterwards and change over the CA's
        // life; pathlen, EKU, and validity carry the constraint.
        params.name_constraints = Some(NameConstraints {
            permitted_subtrees: vec![
                GeneralSubtree::DnsName(String::new()),
                GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    0,
                )),
                GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    0,
                )),
            ],
            excluded_subtrees: Vec::new(),
        });
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Pellicle Local MITM Root CA");
        dn.push(DnType::OrganizationName, "Pellicle Security");
        params.distinguished_name = dn;

        let ca_key = KeyPair::generate()?;
        let ca_cert = params.self_signed(&ca_key)?;
        let ca_cert_pem = ca_cert.pem();
        let ca_key_pem = ca_key.serialize_pem();
        let ca_der = ca_cert.der().clone();
        let issuer = Issuer::new(params, ca_key);

        Ok(Self {
            ca_cert_pem,
            ca_key_pem: Zeroizing::new(ca_key_pem),
            issuer,
            ca_der,
            leaf_cache: Mutex::new(LruCache::new(
                NonZeroUsize::new(LEAF_CACHE_CAPACITY).unwrap(),
            )),
            mint_log: Mutex::new(VecDeque::new()),
        })
    }

    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self> {
        install_pq_provider();
        let ca_key = KeyPair::from_pem(key_pem).context("parse CA private key pem")?;
        let issuer = Issuer::from_ca_cert_pem(cert_pem, ca_key).context("parse CA cert pem")?;
        let mut reader = BufReader::new(cert_pem.as_bytes());
        let ca_der = rustls_pemfile::certs(&mut reader)
            .next()
            .context("no cert found in CA pem")??;

        Ok(Self {
            ca_cert_pem: cert_pem.to_string(),
            ca_key_pem: Zeroizing::new(key_pem.to_string()),
            issuer,
            ca_der,
            leaf_cache: Mutex::new(LruCache::new(
                NonZeroUsize::new(LEAF_CACHE_CAPACITY).unwrap(),
            )),
            mint_log: Mutex::new(VecDeque::new()),
        })
    }

    pub fn cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    pub fn key_pem(&self) -> &str {
        &self.ca_key_pem
    }

    /// SHA-256 fingerprint of the CA certificate DER, colon
    /// separated hex, the form operators compare out of band before
    /// trusting the CA anywhere.
    pub fn fingerprint(&self) -> String {
        fingerprint_der(self.ca_der.as_ref())
    }

    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<rustls::ServerConfig>> {
        let normalized = host.trim().to_ascii_lowercase();
        {
            let mut cache = self.leaf_cache.lock().unwrap();
            if let Some(cfg) = cache.get(&normalized) {
                return Ok(cfg.clone());
            }
        }

        {
            let now = Instant::now();
            let mut log = self.mint_log.lock().unwrap();
            while let Some(front) = log.front() {
                if now.duration_since(*front) >= Duration::from_secs(60) {
                    log.pop_front();
                } else {
                    break;
                }
            }
            if log.len() >= MAX_LEAF_MINTS_PER_MINUTE {
                anyhow::bail!(
                    "leaf certificate mint rate limit exceeded ({MAX_LEAF_MINTS_PER_MINUTE} new hosts per minute); refusing to mint for {normalized}"
                );
            }
            log.push_back(now);
        }

        let mut params = CertificateParams::new(vec![normalized.clone()])?;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - TimeDuration::hours(1);
        params.not_after = now + TimeDuration::days(90);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, &normalized);
        params.distinguished_name = dn;

        let leaf_key = KeyPair::generate()?;
        let leaf_cert = params.signed_by(&leaf_key, &self.issuer)?;
        let leaf_der = leaf_cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        let mut server_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![leaf_der, self.ca_der.clone()], key_der)
            .context("build leaf rustls ServerConfig")?;
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let arc_cfg = Arc::new(server_cfg);

        let mut cache = self.leaf_cache.lock().unwrap();
        cache.put(normalized, arc_cfg.clone());
        Ok(arc_cfg)
    }
}

/// SHA-256 fingerprint of certificate DER, colon separated hex.
pub fn fingerprint_der(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    digest
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Fingerprint of the first certificate in a PEM bundle, for doctor
/// and init output without loading the CA key.
pub fn cert_fingerprint_pem(cert_pem: &str) -> Option<String> {
    let mut reader = BufReader::new(cert_pem.as_bytes());
    let der = rustls_pemfile::certs(&mut reader).next()?.ok()?;
    Some(fingerprint_der(der.as_ref()))
}

impl std::fmt::Debug for CertificateAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertificateAuthority")
            .field("fingerprint", &self.fingerprint())
            .field("ca_key_pem", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaf_minting_is_rate_limited_but_cache_hits_are_not() {
        let ca = CertificateAuthority::generate().unwrap();
        for i in 0..MAX_LEAF_MINTS_PER_MINUTE {
            ca.server_config_for_host(&format!("host{i}.example.com"))
                .unwrap();
        }
        // Cycling to a fresh hostname is refused once the budget is spent.
        assert!(ca.server_config_for_host("one-more.example.com").is_err());
        // A cached host still serves.
        assert!(ca.server_config_for_host("host0.example.com").is_ok());
    }
}
