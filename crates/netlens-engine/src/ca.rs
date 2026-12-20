use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use dashmap::DashMap;
use rcgen::{BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, RootCertStore, ServerConfig};

/// Manages the local NetLens Root CA and dynamically signs per-host leaf certificates
/// for HTTPS and WSS inspection.
pub struct CertificateAuthority {
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_cert_der: CertificateDer<'static>,
    cert_path: PathBuf,
    key_path: PathBuf,
    crypto_provider: Arc<CryptoProvider>,
    host_cache: DashMap<String, Arc<ServerConfig>>,
    upstream_client_config: Arc<ClientConfig>,
}

impl CertificateAuthority {
    pub fn default_dir() -> PathBuf {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".netlens")
    }

    /// Load an existing Root CA from `dir`, or generate a new one if absent.
    pub fn load_or_create<P: AsRef<Path>>(dir: P) -> Result<Arc<Self>> {
        #[allow(deprecated)]
        let crypto_provider = Arc::new(rustls::crypto::ring::default_provider());

        let dir = dir.as_ref();
        std::fs::create_dir_all(dir)?;
        let cert_path = dir.join("ca-cert.pem");
        let key_path = dir.join("ca-key.pem");

        let (ca_cert, ca_key, ca_cert_der) = if cert_path.exists() && key_path.exists() {
            let cert_pem = std::fs::read_to_string(&cert_path)
                .with_context(|| format!("failed reading {}", cert_path.display()))?;
            let key_pem = std::fs::read_to_string(&key_path)
                .with_context(|| format!("failed reading {}", key_path.display()))?;

            let ca_key = KeyPair::from_pem(&key_pem)?;
            let ca_params = CertificateParams::from_ca_cert_pem(&cert_pem)?;
            let ca_cert = ca_params.self_signed(&ca_key)?;

            let mut reader = cert_pem.as_bytes();
            let ca_der = rustls_pemfile::certs(&mut reader)
                .next()
                .transpose()?
                .unwrap_or_else(|| CertificateDer::from(ca_cert.der().to_vec()));

            (ca_cert, ca_key, ca_der)
        } else {
            let mut params = CertificateParams::default();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.key_usages = vec![
                KeyUsagePurpose::KeyCertSign,
                KeyUsagePurpose::CrlSign,
                KeyUsagePurpose::DigitalSignature,
            ];
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, "NetLens Local Root CA");
            dn.push(DnType::OrganizationName, "NetLens Debugger");
            params.distinguished_name = dn;

            let ca_key = KeyPair::generate()?;
            let ca_cert = params.self_signed(&ca_key)?;

            std::fs::write(&cert_path, ca_cert.pem())?;
            std::fs::write(&key_path, ca_key.serialize_pem())?;
            let ca_der = CertificateDer::from(ca_cert.der().to_vec());
            (ca_cert, ca_key, ca_der)
        };

        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let upstream_client_config = Arc::new(
            ClientConfig::builder_with_provider(crypto_provider.clone())
                .with_safe_default_protocol_versions()?
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );

        Ok(Arc::new(Self {
            ca_cert,
            ca_key,
            ca_cert_der,
            cert_path,
            key_path,
            crypto_provider,
            host_cache: DashMap::new(),
            upstream_client_config,
        }))
    }

    pub fn cert_path(&self) -> &Path {
        &self.cert_path
    }

    pub fn key_path(&self) -> &Path {
        &self.key_path
    }

    pub fn upstream_client_config(&self) -> Arc<ClientConfig> {
        self.upstream_client_config.clone()
    }

    /// Return a cached `rustls::ServerConfig` for `host`, generating and signing a leaf cert on demand.
    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>> {
        let host_clean = host.trim().to_ascii_lowercase();
        if let Some(cfg) = self.host_cache.get(&host_clean) {
            return Ok(cfg.clone());
        }

        let mut leaf_params = CertificateParams::new(vec![host_clean.clone()])?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host_clean.clone());
        leaf_params.distinguished_name = dn;

        let leaf_key = KeyPair::generate()?;
        let leaf_cert = leaf_params.signed_by(&leaf_key, &self.ca_cert, &self.ca_key)?;

        let cert_chain = vec![
            CertificateDer::from(leaf_cert.der().to_vec()),
            self.ca_cert_der.clone(),
        ];
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        let mut server_cfg = ServerConfig::builder_with_provider(self.crypto_provider.clone())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(cert_chain, key_der)?;
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        let arc = Arc::new(server_cfg);
        // Bound cache size for low RAM usage on 4 GB machines.
        if self.host_cache.len() > 256 {
            self.host_cache.clear();
        }
        self.host_cache.insert(host_clean, arc.clone());
        Ok(arc)
    }
}
