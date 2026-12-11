//! The proxy's certificate authority.
//!
//! A CA is generated on first run and kept in the data directory (`ca.pem`,
//! `ca.key`, the key readable only by its owner). Each intercepted host gets a
//! leaf certificate signed by it; leaves share one key pair, as in the Java
//! original, because key generation is the slow part.

use anyhow::{Context, Result};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

pub const CA_NAME: &str = "OpenSuite-rs Proxy CA";

pub struct CertificateAuthority {
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_pem: String,
    leaf_key: KeyPair,
    cache: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

fn write_private(path: &Path, data: &str) -> Result<()> {
    std::fs::write(path, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

impl CertificateAuthority {
    /// Loads the CA from `dir`, or creates one there.
    pub fn load_or_create(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        let cert_path = dir.join("ca.pem");
        let key_path = dir.join("ca.key");
        let (ca_cert, ca_key, ca_pem) = if cert_path.exists() && key_path.exists() {
            let pem = std::fs::read_to_string(&cert_path)?;
            let key_pem = std::fs::read_to_string(&key_path)?;
            let key = KeyPair::from_pem(&key_pem).context("ca.key illisible")?;
            let params = CertificateParams::from_ca_cert_pem(&pem).context("ca.pem illisible")?;
            // Re-signing with the same key and subject gives an issuer that the
            // installed ca.pem validates.
            let cert = params.self_signed(&key)?;
            (cert, key, pem)
        } else {
            let key = KeyPair::generate()?;
            let mut params = CertificateParams::default();
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, CA_NAME);
            dn.push(DnType::OrganizationName, "OpenSuite-rs");
            dn.push(DnType::OrganizationalUnitName, "Certificate Authority");
            params.distinguished_name = dn;
            params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
            params.key_usages = vec![
                KeyUsagePurpose::KeyCertSign,
                KeyUsagePurpose::CrlSign,
                KeyUsagePurpose::DigitalSignature,
            ];
            let now = time::OffsetDateTime::now_utc();
            params.not_before = now - time::Duration::days(1);
            params.not_after = now + time::Duration::days(3650);
            params.serial_number = Some(rand::random::<u64>().into());
            let cert = params.self_signed(&key)?;
            let pem = cert.pem();
            std::fs::write(&cert_path, &pem)?;
            write_private(&key_path, &key.serialize_pem())?;
            tracing::info!("nouvelle CA créée : {}", cert_path.display());
            (cert, key, pem)
        };
        Ok(CertificateAuthority {
            ca_cert,
            ca_key,
            ca_pem,
            leaf_key: KeyPair::generate()?,
            cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    pub fn ca_der(&self) -> Vec<u8> {
        self.ca_cert.der().to_vec()
    }

    /// A TLS server configuration presenting a certificate for `host`.
    /// `http2` advertises the `h2` ALPN protocol alongside HTTP/1.1.
    pub fn server_config(&self, host: &str, http2: bool) -> Result<Arc<ServerConfig>> {
        let host = host.to_ascii_lowercase();
        let cache_key = format!("{}|{}", host, http2 as u8);
        if let Some(c) = self.cache.lock().unwrap().get(&cache_key) {
            return Ok(c.clone());
        }
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host.replace(',', ""));
        dn.push(DnType::OrganizationName, "OpenSuite-rs");
        params.distinguished_name = dn;
        params.subject_alt_names = match host.parse::<IpAddr>() {
            Ok(ip) => vec![SanType::IpAddress(ip)],
            Err(_) => vec![SanType::DnsName(host.clone().try_into()?)],
        };
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::days(1);
        params.not_after = now + time::Duration::days(365);
        params.serial_number = Some(rand::random::<u64>().into());
        let leaf = params.signed_by(&self.leaf_key, &self.ca_cert, &self.ca_key)?;

        let chain: Vec<CertificateDer<'static>> =
            vec![leaf.der().clone(), self.ca_cert.der().clone()];
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.leaf_key.serialize_der()));
        let mut cfg = ServerConfig::builder_with_provider(Arc::new(ring_provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(chain, key)?;
        // Offer h2 first when enabled, so an h2-capable browser negotiates it.
        cfg.alpn_protocols = if http2 {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            vec![b"http/1.1".to_vec()]
        };
        let cfg = Arc::new(cfg);
        self.cache.lock().unwrap().insert(cache_key, cfg.clone());
        Ok(cfg)
    }
}

#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_then_reloads() {
        let dir = tempfile::tempdir().unwrap();
        let a = CertificateAuthority::load_or_create(dir.path()).unwrap();
        a.server_config("example.com", true).unwrap();
        a.server_config("127.0.0.1", false).unwrap();
        let pem = a.ca_pem().to_string();
        let b = CertificateAuthority::load_or_create(dir.path()).unwrap();
        assert_eq!(pem, b.ca_pem());
        b.server_config("example.com", true).unwrap();
    }
}
