/* STATIC Proxy (AGPL-3.0)

Copyright (C) 2025 - 404 Contributors

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>.

*/

use std::{
    fs,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use anyhow::{anyhow, Result};
use parking_lot::Mutex;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType, IsCa,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{self, sign::CertifiedKey};

use crate::{
    config::{managed_ca_cert_path, managed_cache_dir, managed_keystore_blob_path, TlsConfig},
    ensure_rustls_crypto_provider,
    keystore::build_keystore,
};

/// TlsProvider handles all the certificate magic that makes MITM interception work.
#[derive(Debug)]
pub struct TlsProvider {
    ca: CertificateAuthority,
    cache: CertificateCache,
}

const FALLBACK_SNI: &str = "static.local";

impl TlsProvider {
    /// Initializes the TlsProvider by loading or generating the CA certificate.
    ///
    /// First Run:
    /// If no CA exists at the configured paths, generates a new self-signed CA and writes
    /// Subsequent Runs:
    /// Loads the existing CA from disk using rcgen's PEM parsing utilities.
    pub async fn new(cfg: TlsConfig) -> Result<Self> {
        let ca = load_or_generate_ca(&cfg)?;

        Ok(Self {
            ca,
            cache: CertificateCache::new(),
        })
    }

    /// Returns a rustls CertifiedKey for the given server name (SNI hostname).
    ///
    /// If we've already issued a certificate for this hostname, return the cached Arc.
    pub fn certified_key(&self, server_name: &str) -> Result<Arc<CertifiedKey>> {
        let cache_key = normalize_sni(server_name);

        if let Some(hit) = self.cache.get(&cache_key) {
            tracing::trace!(sni = %cache_key, "using cached leaf certificate");
            return Ok(hit);
        }

        let leaf = self.ca.issue_leaf(&cache_key)?;
        let certified = build_certified_key(&leaf, &self.ca)?;

        let arc = Arc::new(certified);
        self.cache.insert(cache_key.clone(), arc.clone());
        tracing::debug!(sni = %cache_key, "issued new leaf certificate");
        Ok(arc)
    }

    /// Grabs cache metrics for telemetry or debugging.
    pub fn cache_metrics(&self) -> CacheMetrics {
        self.cache.metrics()
    }
}

pub(crate) fn initialize_ca_material(cfg: &TlsConfig) -> Result<()> {
    let _ = load_or_generate_ca(cfg)?;
    Ok(())
}

pub(crate) fn current_ca_certificate_pem(_cfg: &TlsConfig) -> Result<String> {
    public_pem(managed_ca_cert_path())
}
fn public_pem(path: &std::path::Path) -> Result<String> {
    let bytes = crate::keystore::read_material(path, false)?
        .ok_or_else(|| anyhow!("missing CA certificate"))?;
    checked_root(&bytes)?;
    Ok(String::from_utf8(bytes)?)
}
fn checked_root(bytes: &[u8]) -> Result<btls::x509::X509> {
    use btls::{asn1::Asn1Time, nid::Nid, x509::X509};
    let text = std::str::from_utf8(bytes)?.trim();
    anyhow::ensure!(
        text.starts_with("-----BEGIN CERTIFICATE-----")
            && text.ends_with("-----END CERTIFICATE-----")
            && text.matches("-----BEGIN").count() == 1,
        "expected one public root certificate"
    );
    let root = X509::from_pem(bytes)?;
    let now = Asn1Time::days_from_now(0)?;
    anyhow::ensure!(
        root.not_before().compare(&now)?.is_le() && root.not_after().compare(&now)?.is_gt(),
        "CA outside validity period"
    );
    let key = root.public_key()?;
    let mut names = root.subject_name().entries();
    anyhow::ensure!(
        names
            .next()
            .is_some_and(|cn| cn.object().nid() == Nid::COMMONNAME
                && cn.data().as_slice() == b"STATIC Local CA")
            && names.next().is_none()
            && root.subject_name().to_der()? == root.issuer_name().to_der()?
            && root.verify(&key)?,
        "invalid STATIC CA"
    );
    Ok(root)
}

#[derive(Debug)]
struct CertificateCache {
    store: Mutex<lru::LruCache<String, CachedCert>>,
    ttl: Duration,
    stats: CacheStats,
}

/// Wraps a cached certificate with its creation timestamp for TTL checks.
#[derive(Debug, Clone)]
struct CachedCert {
    key: Arc<CertifiedKey>,
    created_at: Instant,
}

impl CertificateCache {
    /// Creates an empty certificate cache with 24-hour TTL.
    fn new() -> Self {
        Self {
            store: Mutex::new(lru::LruCache::new(
                std::num::NonZeroUsize::new(1024).unwrap(),
            )),
            ttl: Duration::from_secs(24 * 60 * 60), // 24 hours
            stats: CacheStats::new(),
        }
    }

    /// Grabs a cached certificate for the given hostname, respecting TTL.
    fn get(&self, host: &str) -> Option<Arc<CertifiedKey>> {
        match self.store.lock().get(host) {
            Some(cached) => {
                if cached.created_at.elapsed() < self.ttl {
                    self.stats.record_hit();
                    Some(cached.key.clone())
                } else {
                    self.stats.record_regeneration();
                    tracing::debug!(host, age_secs = ?cached.created_at.elapsed().as_secs(), "certificate expired, regenerating");
                    None
                }
            }
            None => {
                self.stats.record_miss();
                None
            }
        }
    }

    /// Inserts a newly-issued cert into the cache with current timestamp.
    fn insert(&self, host: String, key: Arc<CertifiedKey>) {
        let cached = CachedCert {
            key,
            created_at: Instant::now(),
        };
        self.store.lock().put(host, cached);
    }

    fn metrics(&self) -> CacheMetrics {
        self.stats.snapshot()
    }
}

/// Wraps a self-signed root CA certificate and its private key.
struct CertificateAuthority {
    cert: Certificate,
    issuer_der: Vec<u8>,
}

const CA_KEY_NAME: &str = "ca_key";

// Custom Debug impl because rcgen::Certificate doesn't implement Debug.
impl std::fmt::Debug for CertificateAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "CertificateAuthority {{ cert: <opaque rcgen::Certificate> }}"
        )
    }
}

impl CertificateAuthority {
    /// Loads existing CA from disk, or generates a fresh one if none exists.
    ///
    /// **Errors:**
    /// - Filesystem errors (permission denied, disk full, etc.)
    /// - PEM parsing errors (malformed CA files from manual editing)
    /// - rcgen errors (invalid cert params, unsupported key types)
    fn load_or_generate(cfg: &TlsConfig) -> Result<Self> {
        let path = managed_ca_cert_path();
        let store = build_keystore(&cfg.keystore, managed_keystore_blob_path().to_path_buf());
        Self::open_pair(path, store.as_ref())
    }

    fn open_pair(path: &std::path::Path, store: &dyn crate::keystore::KeyStore) -> Result<Self> {
        use zeroize::Zeroizing;
        let parent = path.parent().ok_or_else(|| anyhow!("missing CA parent"))?;
        fs::create_dir_all(parent)?;
        let mut opts = fs::OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.custom_flags(
                windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT,
            );
        }
        let lock = opts.open(parent.join(".ca.lock"))?;
        anyhow::ensure!(lock.metadata()?.is_file(), "invalid CA lock");
        lock.try_lock()
            .map_err(|e| anyhow!("CA setup unavailable: {e}"))?;
        let public = crate::keystore::read_material(path, false)?;
        let key = store.get_secret(CA_KEY_NAME)?.map(Zeroizing::new);
        match (public, key) {
            (Some(bytes), Some(key)) => {
                let root = checked_root(&bytes)?;
                let key_pair = rcgen::KeyPair::from_pem(std::str::from_utf8(&key)?)?;
                anyhow::ensure!(
                    root.public_key()?.public_key_to_der()? == key_pair.public_key_der(),
                    "CA key mismatch. Restore the original matching pair"
                );
                let cert = generate_ca(Some(key_pair))?;
                Ok(Self {
                    cert,
                    issuer_der: root.to_der()?,
                })
            }
            (None, None) => {
                let cert = generate_ca(None)?;
                let pem = cert.serialize_pem()?;
                let issuer_der = checked_root(pem.as_bytes())?.to_der()?;
                let secret = Zeroizing::new(cert.serialize_private_key_pem());
                store.set_secret(CA_KEY_NAME, secret.as_bytes())?;
                let saved = store.get_secret(CA_KEY_NAME)?.map(Zeroizing::new);
                anyhow::ensure!(
                    saved
                        .as_ref()
                        .is_some_and(|k| k.as_slice() == secret.as_bytes()),
                    "signing key readback failed"
                );
                crate::keystore::write_material(path, pem.as_bytes())?;
                Ok(Self { cert, issuer_der })
            }
            _ => Err(anyhow!(
                "incomplete CA. Restore the original certificate and signing key before starting"
            )),
        }
    }
    /// Issues a new leaf certificate for the given hostname, signed by this CA.
    fn issue_leaf(&self, server_name: &str) -> Result<Certificate> {
        // Start with default params for a server certificate (not a CA)
        let mut params = CertificateParams::new(vec![server_name.to_owned()]);

        // Use ECDSA P-256 to match the CA's algorithm
        params.alg = &PKCS_ECDSA_P256_SHA256;

        // Set the distinguished name (CN, O, etc.)
        params.distinguished_name = dn_for(server_name);
        params.not_before = time::OffsetDateTime::now_utc() - time::Duration::minutes(5);
        params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(30);
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];

        // Generate the certificate with a new private key
        let cert = Certificate::from_params(params)?;
        Ok(cert)
    }
}

fn load_or_generate_ca(cfg: &TlsConfig) -> Result<CertificateAuthority> {
    ensure_rustls_crypto_provider()?;

    let cache_dir = managed_cache_dir();

    if let Some(parent) = cache_dir.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::create_dir_all(cache_dir)?;

    CertificateAuthority::load_or_generate(cfg)
}

/// Converts rcgen Certificate into rustls CertifiedKey (cert chain + signing key).
fn build_certified_key(leaf: &Certificate, signer: &CertificateAuthority) -> Result<CertifiedKey> {
    // Serialize leaf cert, signing it with the CA's private key
    let leaf_der = CertificateDer::from(leaf.serialize_der_with_signer(&signer.cert)?);

    // Serialize CA cert (public part only, no private key)
    let issuer_der = CertificateDer::from(signer.issuer_der.clone());

    // Extract leaf's private key as PKCS#8 DER (not the CA's key!)
    let priv_key = PrivatePkcs8KeyDer::from(leaf.serialize_private_key_der());

    // Convert to rustls SigningKey using aws-lc-rs backend
    let signing_key = any_supported_type(&PrivateKeyDer::from(priv_key))?;

    // Build the chain: leaf first, then issuer (standard X.509 order)
    let chain = vec![leaf_der, issuer_der];

    Ok(CertifiedKey::new(chain, signing_key))
}

fn normalize_sni(server_name: &str) -> String {
    let trimmed = server_name.trim();
    if trimmed.is_empty() {
        FALLBACK_SNI.to_string()
    } else {
        trimmed.to_ascii_lowercase()
    }
}

#[derive(Debug, Clone)]
pub struct CacheMetrics {
    pub hits: u64,
    pub misses: u64,
    pub regenerations: u64,
}

#[derive(Debug)]
struct CacheStats {
    hits: AtomicU64,
    misses: AtomicU64,
    regenerations: AtomicU64,
}

impl CacheStats {
    fn new() -> Self {
        Self {
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            regenerations: AtomicU64::new(0),
        }
    }

    fn record_hit(&self) {
        self.hits.fetch_add(1, Ordering::Relaxed);
    }

    fn record_miss(&self) {
        self.misses.fetch_add(1, Ordering::Relaxed);
    }

    fn record_regeneration(&self) {
        self.regenerations.fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> CacheMetrics {
        CacheMetrics {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            regenerations: self.regenerations.load(Ordering::Relaxed),
        }
    }
}

/// Generates a new self-signed Certificate Authority (CA) certificate.
fn generate_ca(key: Option<rcgen::KeyPair>) -> Result<Certificate> {
    let mut params = CertificateParams::default();

    // Use ECDSA P-256 for performance and compatibility
    params.alg = &PKCS_ECDSA_P256_SHA256;

    // Mark this cert as a CA (can sign other certs)
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_pair = key;
    params.not_before = time::OffsetDateTime::now_utc() - time::Duration::minutes(5);
    params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(3650);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];

    // Set subject distinguished name (shows up in browser cert viewer)
    params.distinguished_name = dn_for("STATIC Local CA");

    // Generate the self-signed cert with a new private key
    Ok(Certificate::from_params(params)?)
}

/// Constructs an X.509 Distinguished Name (DN) for the given common name.
fn dn_for(common_name: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();

    // Set Common Name (shows up as "Issued to" in browsers)
    dn.push(DnType::CommonName, common_name);

    dn
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::KeyStore;
    #[derive(Default)]
    struct Store {
        reads: AtomicU64,
        key: Mutex<Option<Vec<u8>>>,
    }
    impl KeyStore for Store {
        fn get_secret(&self, _: &str) -> Result<Option<Vec<u8>>> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            Ok(self.key.lock().clone())
        }
        fn set_secret(&self, _: &str, value: &[u8]) -> Result<()> {
            *self.key.lock() = Some(value.to_vec());
            Ok(())
        }
    }
    #[test]
    fn signed_chain_reuses_exact_root_and_status_never_unlocks() {
        crate::ensure_rustls_crypto_provider().unwrap();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("ca.pem");
        let store = Store::default();
        let first = CertificateAuthority::open_pair(&path, &store).unwrap();
        let original = fs::read(&path).unwrap();
        let time = fs::metadata(&path).unwrap().modified().unwrap();
        store.reads.store(0, Ordering::Relaxed);
        for _ in 0..12 {
            assert_eq!(public_pem(&path).unwrap().as_bytes(), original);
        }
        assert_eq!(store.reads.load(Ordering::Relaxed), 0);
        let next = CertificateAuthority::open_pair(&path, &store).unwrap();
        assert_eq!(store.reads.load(Ordering::Relaxed), 1);
        assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), time);
        let chain = build_certified_key(&next.issue_leaf("origin.test").unwrap(), &next).unwrap();
        assert_eq!(chain.cert[1].as_ref(), first.issuer_der);
        let verifying_key = checked_root(&original).unwrap().public_key().unwrap();
        assert!(btls::x509::X509::from_der(chain.cert[0].as_ref())
            .unwrap()
            .verify(&verifying_key)
            .unwrap());
        store
            .set_secret(
                CA_KEY_NAME,
                generate_ca(None)
                    .unwrap()
                    .serialize_private_key_pem()
                    .as_bytes(),
            )
            .unwrap();
        assert!(CertificateAuthority::open_pair(&path, &store).is_err());
        *store.key.lock() = None;
        assert!(CertificateAuthority::open_pair(&path, &store).is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
    }
    #[test]
    fn private_material_cannot_clobber_an_existing_file() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("key");
        crate::keystore::write_material(&path, b"original").unwrap();
        assert!(crate::keystore::write_material(&path, b"other").is_err());
        assert_eq!(
            crate::keystore::read_material(&path, true)
                .unwrap()
                .unwrap(),
            b"original"
        );
        #[cfg(unix)]
        {
            let link = temp.path().join("link");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(crate::keystore::read_material(&link, true).is_err());
            fs::hard_link(&path, temp.path().join("hard")).unwrap();
            assert!(crate::keystore::read_material(&path, true).is_err());
        }
    }
}
