use anyhow::{Context, Result};
use lru::LruCache;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::io::BufReader;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

pub struct CertificateAuthority {
    ca_cert_pem: String,
    ca_key_pem: String,
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_der: CertificateDer<'static>,
    leaf_cache: Mutex<LruCache<String, Arc<rustls::ServerConfig>>>,
}

impl CertificateAuthority {
    pub fn generate() -> Result<Self> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Pellicle Local MITM Root CA");
        dn.push(DnType::OrganizationName, "Pellicle Security");
        params.distinguished_name = dn;

        let ca_key = KeyPair::generate()?;
        let ca_cert = params.self_signed(&ca_key)?;
        let ca_cert_pem = ca_cert.pem();
        let ca_key_pem = ca_key.serialize_pem();
        let ca_der = ca_cert.der().clone();

        Ok(Self {
            ca_cert_pem,
            ca_key_pem,
            ca_cert,
            ca_key,
            ca_der,
            leaf_cache: Mutex::new(LruCache::new(NonZeroUsize::new(512).unwrap())),
        })
    }

    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self> {
        let ca_key = KeyPair::from_pem(key_pem).context("parse CA private key pem")?;
        let params = CertificateParams::from_ca_cert_pem(cert_pem)
            .context("parse CA cert params from pem")?;
        let ca_cert = params.self_signed(&ca_key)?;
        let mut reader = BufReader::new(cert_pem.as_bytes());
        let ca_der = rustls_pemfile::certs(&mut reader)
            .next()
            .context("no cert found in CA pem")??;

        Ok(Self {
            ca_cert_pem: cert_pem.to_string(),
            ca_key_pem: key_pem.to_string(),
            ca_cert,
            ca_key,
            ca_der,
            leaf_cache: Mutex::new(LruCache::new(NonZeroUsize::new(512).unwrap())),
        })
    }

    pub fn cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    pub fn key_pem(&self) -> &str {
        &self.ca_key_pem
    }

    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<rustls::ServerConfig>> {
        let normalized = host.trim().to_ascii_lowercase();
        {
            let mut cache = self.leaf_cache.lock().unwrap();
            if let Some(cfg) = cache.get(&normalized) {
                return Ok(cfg.clone());
            }
        }

        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut params = CertificateParams::new(vec![normalized.clone()])?;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, &normalized);
        params.distinguished_name = dn;

        let leaf_key = KeyPair::generate()?;
        let leaf_cert = params.signed_by(&leaf_key, &self.ca_cert, &self.ca_key)?;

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
