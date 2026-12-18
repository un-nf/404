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
    path::{Path, PathBuf},
    sync::OnceLock,
};

use crate::keystore::{KeystoreConfig, KeystoreMode};
use anyhow::{anyhow, Context, Result};
use directories::ProjectDirs;
use serde::Deserialize;

const APP_QUALIFIER: &str = "io";
const APP_ORGANIZATION: &str = "404";
const APP_NAME: &str = "static_proxy";
const LEGACY_MANAGED_CA_CERT_PATH: &str = "certs/static-ca.crt";
const LEGACY_MANAGED_CA_KEY_PATH: &str = "certs/static-ca.key";
const LEGACY_MANAGED_CACHE_DIR: &str = "certs/cache";
const MANAGED_CA_CERT_RELATIVE_PATH: &str = "certs/static-ca.crt";
const MANAGED_KEYSTORE_BLOB_RELATIVE_PATH: &str = "certs/static-ca.key.dpapi";
const MANAGED_CACHE_RELATIVE_PATH: &str = "certs/cache";

static MANAGED_DATA_DIR: OnceLock<PathBuf> = OnceLock::new();
static MANAGED_CA_CERT_PATH: OnceLock<PathBuf> = OnceLock::new();
static MANAGED_KEYSTORE_BLOB_PATH: OnceLock<PathBuf> = OnceLock::new();
static MANAGED_CACHE_DIR: OnceLock<PathBuf> = OnceLock::new();
static MANAGED_CONTROL_TOKEN_PATH: OnceLock<PathBuf> = OnceLock::new();

fn managed_data_dir() -> &'static PathBuf {
    MANAGED_DATA_DIR.get_or_init(|| {
        // Integration tests isolate CA/cache/control state. Release binaries
        // always retain the OS-managed directory and ignore this variable.
        #[cfg(debug_assertions)]
        if let Some(directory) = std::env::var_os("STATIC_TEST_DATA_DIR") {
            let directory = PathBuf::from(directory);
            assert!(
                directory.is_absolute(),
                "STATIC_TEST_DATA_DIR must be absolute"
            );
            return directory;
        }
        ProjectDirs::from(APP_QUALIFIER, APP_ORGANIZATION, APP_NAME)
            .expect("STATIC requires an OS app-data directory")
            .data_local_dir()
            .to_path_buf()
    })
}

pub fn managed_ca_cert_path() -> &'static Path {
    MANAGED_CA_CERT_PATH
        .get_or_init(|| managed_data_dir().join(MANAGED_CA_CERT_RELATIVE_PATH))
        .as_path()
}

pub fn managed_keystore_blob_path() -> &'static Path {
    MANAGED_KEYSTORE_BLOB_PATH
        .get_or_init(|| managed_data_dir().join(MANAGED_KEYSTORE_BLOB_RELATIVE_PATH))
        .as_path()
}

pub fn managed_cache_dir() -> &'static Path {
    MANAGED_CACHE_DIR
        .get_or_init(|| managed_data_dir().join(MANAGED_CACHE_RELATIVE_PATH))
        .as_path()
}

/// Default per-install control token path. Production control authentication
/// is mandatory, so configs without an explicit token path still use a
/// generated owner-only token in the managed data directory.
pub fn managed_control_token_path() -> &'static Path {
    MANAGED_CONTROL_TOKEN_PATH
        .get_or_init(|| managed_data_dir().join("control-token"))
        .as_path()
}

/// Configuration loaders and structures for the STATIC proxy.
///
/// These types mirror `static.example.toml`, apply sane defaults, and normalize any
/// operator-supplied relative paths so downstream components can assume absolute inputs
/// where it is safe to do so.
#[derive(Debug, Clone, Deserialize)]
/// Top-level configuration parsed from the STATIC TOML file.
///
/// Each nested struct captures one subsystem (listener, TLS, pipeline, HTTP/3, telemetry)
/// so changes can stay localized and audit-friendly.
pub struct StaticConfig {
    /// Listener configuration (bind address, port, and protocol expectations).
    pub listener: ListenerConfig,
    /// Control-plane authentication configuration.
    #[serde(default)]
    pub control: ControlConfig,
    /// TLS configuration (on-disk CA material and cache layout).
    pub tls: TlsConfig,
    /// Pipeline configuration (profile lookup paths plus stage toggles).
    pub pipeline: PipelineConfig,
    /// HTTP/3 runtime configuration (QUIC listener options and feature gating).
    #[serde(default)]
    pub http3: Http3Config,
    /// Telemetry configuration (stdout vs structured log output).
    pub telemetry: TelemetryConfig,
}

impl StaticConfig {
    /// Reads the config file, deserializes TOML, and normalizes safe relative paths.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read config file: {}", path.display()))?;
        let mut raw_cfg: RawStaticConfig = toml::from_str(&raw)
            .with_context(|| format!("invalid STATIC config: {}", path.display()))?;

        let base_dir = path.parent();
        Self::absolutize_dir(base_dir, &mut raw_cfg.pipeline.profiles_path);
        Self::absolutize_optional_path(base_dir, &mut raw_cfg.control.token_path);

        let tls = Self::build_managed_tls_config(raw_cfg.tls)?;

        let cfg = StaticConfig {
            listener: raw_cfg.listener,
            control: raw_cfg.control,
            tls,
            pipeline: raw_cfg.pipeline,
            http3: raw_cfg.http3,
            telemetry: raw_cfg.telemetry,
        };

        Ok(cfg)
    }

    /// Builds a minimal runtime config for standalone binary usage.
    pub fn default_for_cli(profiles_path: PathBuf) -> Self {
        let keystore_mode = if cfg!(target_os = "linux") {
            KeystoreMode::File
        } else {
            KeystoreMode::Keychain
        };

        Self {
            listener: ListenerConfig::default(),
            control: ControlConfig::default(),
            tls: TlsConfig {
                keystore: KeystoreConfig {
                    mode: keystore_mode,
                    ..KeystoreConfig::default()
                },
            },
            pipeline: PipelineConfig {
                tls_compatibility: false,
                timezone: None,
                advertised_storage: Default::default(),
                profiles_path,
                default_profile: None,
                js_debug: false,
                alt_svc_strategy: AltSvcStrategy::Normalize,
                body_limits: BodyLimitsConfig::default(),
            },
            http3: Http3Config::default(),
            telemetry: TelemetryConfig::default(),
        }
    }

    /// Helper that resolves relative directories against the config file's location.
    fn absolutize_dir(base_dir: Option<&Path>, target: &mut PathBuf) {
        if target.is_relative() {
            if let Some(dir) = base_dir {
                *target = dir.join(&*target);
            }
        }
    }

    fn absolutize_optional_path(base_dir: Option<&Path>, target: &mut Option<PathBuf>) {
        if let Some(path) = target.as_mut() {
            Self::absolutize_dir(base_dir, path);
        }
    }

    fn build_managed_tls_config(raw_tls: RawTlsConfig) -> Result<TlsConfig> {
        Self::require_legacy_managed_path(
            raw_tls.ca_cert_path.as_deref(),
            LEGACY_MANAGED_CA_CERT_PATH,
            "tls.ca_cert_path",
        )?;
        Self::require_legacy_managed_path(
            raw_tls.ca_key_path.as_deref(),
            LEGACY_MANAGED_CA_KEY_PATH,
            "tls.ca_key_path",
        )?;
        Self::require_legacy_managed_path(
            raw_tls.cache_dir.as_deref(),
            LEGACY_MANAGED_CACHE_DIR,
            "tls.cache_dir",
        )?;

        Ok(TlsConfig {
            keystore: raw_tls.keystore,
        })
    }

    fn require_legacy_managed_path(
        raw_path: Option<&Path>,
        expected: &str,
        field_name: &str,
    ) -> Result<()> {
        if let Some(path) = raw_path {
            if path != Path::new(expected) {
                return Err(anyhow!(
                    "{field_name} is managed by STATIC and may not be overridden"
                ));
            }
        }

        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
struct RawStaticConfig {
    pub listener: ListenerConfig,
    #[serde(default)]
    pub control: ControlConfig,
    pub tls: RawTlsConfig,
    pub pipeline: PipelineConfig,
    #[serde(default)]
    pub http3: Http3Config,
    pub telemetry: TelemetryConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ControlConfig {
    #[serde(default = "default_bind_address")]
    pub bind_address: String,
    #[serde(default)]
    pub token_path: Option<PathBuf>,
}

impl Default for ControlConfig {
    fn default() -> Self {
        Self {
            bind_address: default_bind_address(),
            token_path: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct RawTlsConfig {
    #[serde(default)]
    pub ca_cert_path: Option<PathBuf>,
    #[serde(default)]
    pub ca_key_path: Option<PathBuf>,
    #[serde(default)]
    pub cache_dir: Option<PathBuf>,
    #[serde(default)]
    pub keystore: KeystoreConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ListenerConfig {
    /// Bind address for the TLS listener (defaults to loopback for local testing).
    #[serde(default = "default_bind_address")]
    pub bind_address: String,
    /// TCP port used for inbound client connections.
    #[serde(default = "default_bind_port")]
    pub bind_port: u16,
    /// Whether clients speak TLS (default) or plaintext HTTP into the proxy.
    #[serde(default)]
    pub proxy_protocol: ProxyProtocol,
}

impl Default for ListenerConfig {
    fn default() -> Self {
        Self {
            bind_address: default_bind_address(),
            bind_port: default_bind_port(),
            proxy_protocol: ProxyProtocol::default(),
        }
    }
}

/// Default listener bind address (loopback).
fn default_bind_address() -> String {
    "127.0.0.1".into()
}

/// Default listener port when none is provided.
fn default_bind_port() -> u16 {
    8443
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyProtocol {
    /// Terminate TLS inline before parsing HTTP.
    Tls,
    /// Treat the socket as plaintext HTTP (useful for testing).
    Plain,
}

impl Default for ProxyProtocol {
    fn default() -> Self {
        ProxyProtocol::Tls
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct TlsConfig {
    /// Keystore backend selection (file, keychain, etc.). Defaults to keychain unless a caller selects file explicitly.
    pub keystore: KeystoreConfig,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            keystore: KeystoreConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct PipelineConfig {
    #[serde(default)]
    pub tls_compatibility: bool,
    #[serde(default)]
    pub timezone: Option<String>,
    /// Explicit advertised browser storage; physical capacity is never queried.
    #[serde(default)]
    pub advertised_storage: crate::profile_overrides::StorageOverrides,
    /// Path to the fingerprint profile directory or JSON bundle (relative paths resolve beside the config file).
    pub profiles_path: PathBuf,
    /// Profile name applied when routing logic does not override the fingerprint plan.
    #[serde(default)]
    pub default_profile: Option<String>,
    /// Turns on verbose JS injection logging so CSP/script issues are easier to spot.
    #[serde(default)]
    pub js_debug: bool,
    /// Strategy for Alt-Svc header handling (remove, normalize, or redirect for HTTP/3 suppression).
    #[serde(default)]
    pub alt_svc_strategy: AltSvcStrategy,
    /// Hard caps for buffered request, response, and decompressed HTML bodies.
    #[serde(default)]
    pub body_limits: BodyLimitsConfig,
}

impl PipelineConfig {
    pub fn selected_profile(&self) -> Option<&str> {
        self.default_profile
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct BodyLimitsConfig {
    #[serde(default = "default_request_body_limit_bytes")]
    pub max_request_body_bytes: usize,
    #[serde(default = "default_response_body_limit_bytes")]
    pub max_response_body_bytes: usize,
    #[serde(default = "default_decompressed_html_limit_bytes")]
    pub max_decompressed_html_bytes: usize,
}

impl Default for BodyLimitsConfig {
    fn default() -> Self {
        Self {
            max_request_body_bytes: default_request_body_limit_bytes(),
            max_response_body_bytes: default_response_body_limit_bytes(),
            max_decompressed_html_bytes: default_decompressed_html_limit_bytes(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Http3Config {
    /// Turns on the QUIC listener + HTTP/3 data plane when true.
    #[serde(default)]
    pub enabled: bool,
    /// Bind address for the QUIC endpoint (defaults to the TCP listener address).
    #[serde(default = "default_http3_bind_address")]
    pub bind_address: String,
    /// Bind port for QUIC datagrams (defaults to TCP listener port + 1).
    #[serde(default = "default_http3_bind_port")]
    pub bind_port: u16,
}

impl Default for Http3Config {
    fn default() -> Self {
        Self {
            enabled: false,
            bind_address: default_http3_bind_address(),
            bind_port: default_http3_bind_port(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AltSvcStrategy {
    /// Strip Alt-Svc responses before sending to the client.
    Remove,
    /// Normalize Alt-Svc headers (default).
    Normalize,
    /// Rewrite Alt-Svc to redirect to another endpoint.
    Redirect,
}

impl Default for AltSvcStrategy {
    fn default() -> Self {
        AltSvcStrategy::Normalize
    }
}

fn default_request_body_limit_bytes() -> usize {
    16 * 1024 * 1024
}

fn default_response_body_limit_bytes() -> usize {
    32 * 1024 * 1024
}

fn default_decompressed_html_limit_bytes() -> usize {
    16 * 1024 * 1024
}

fn default_http3_bind_address() -> String {
    default_bind_address()
}

fn default_http3_bind_port() -> u16 {
    default_bind_port().saturating_add(1)
}

#[derive(Debug, Clone, Deserialize)]
pub struct TelemetryConfig {
    /// Telemetry output: human-friendly stdout or structured JSON.
    #[serde(default)]
    pub mode: TelemetryMode,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            mode: TelemetryMode::default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TelemetryMode {
    /// No per-flow output or in-memory event history.
    Off,
    /// Print structured, readable logs to stdout.
    Stdout,
    /// Emit JSON objects for ingestion systems.
    Json,
}

impl Default for TelemetryMode {
    fn default() -> Self {
        TelemetryMode::Off
    }
}