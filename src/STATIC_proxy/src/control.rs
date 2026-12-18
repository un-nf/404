use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use anyhow::{anyhow, bail, Context, Result};
use axum::{
    extract::{Request, State},
    http::{header, uri::Authority, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::{net::TcpListener, sync::watch};

use crate::{
    config::{managed_ca_cert_path, managed_control_token_path, StaticConfig},
    proxy::stages::{ProfileCatalogEntry, ProfileStore},
    telemetry,
    tls::{
        cert::{current_ca_certificate_pem, initialize_ca_material},
        profiles::validate_profile_coherence,
    },
};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ControlMode {
    Proxy,
    Control,
}

#[derive(Clone)]
pub struct ControlPlane {
    config: StaticConfig,
    control_token: String,
    mode: ControlMode,
    profile_store: ProfileStore,
    ready: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
}

#[derive(Clone)]
struct ControlState {
    config: StaticConfig,
    control_token: String,
    mode: ControlMode,
    profile_store: ProfileStore,
    ready: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
}

#[derive(Serialize)]
struct StatusResponse {
    mode: ControlMode,
    ready: bool,
}

#[derive(Serialize)]
struct CaStatusResponse {
    cert_path: String,
    exists: bool,
    cert_pem: String,
}

#[derive(Serialize)]
struct StopResponse {
    stopping: bool,
}

#[derive(Serialize)]
struct TelemetrySnapshotResponse {
    events: Vec<telemetry::TelemetryEvent>,
}

#[derive(Deserialize)]
struct ProfileValidationRequest {
    profile: Value,
}

#[derive(Serialize)]
struct ProfileValidationResponse {
    warnings: Vec<String>,
}

#[derive(Serialize)]
struct ProfileCatalogResponse {
    active_profile: Option<ProfileCatalogEntry>,
    profiles: Vec<ProfileCatalogEntry>,
}

#[derive(Serialize)]
struct ActiveProfileResponse {
    active_profile: Option<ProfileCatalogEntry>,
}

#[derive(Deserialize)]
struct ProfileSelectionRequest {
    profile: String,
}

#[derive(Serialize)]
struct ProfileSelectionResponse {
    active_profile: ProfileCatalogEntry,
}

impl ControlPlane {
    pub fn new(
        config: StaticConfig,
        mode: ControlMode,
        ready: Arc<AtomicBool>,
        shutdown_tx: watch::Sender<bool>,
        profile_store: ProfileStore,
    ) -> Result<Self> {
        let control_token = load_control_token(&config)
            .context("STATIC control token must be readable or securely generatable")?;
        Ok(Self {
            config,
            control_token,
            mode,
            profile_store,
            ready,
            shutdown_tx,
        })
    }

    pub fn request_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    pub async fn run(self) -> Result<()> {
        let bind_ip = self
            .config
            .control
            .bind_address
            .parse::<IpAddr>()
            .map_err(|e| {
                anyhow::anyhow!(
                    "invalid control.bind_address '{}': {e}",
                    self.config.control.bind_address
                )
            })?;
        if !bind_ip.is_loopback() {
            bail!(
                "control.bind_address '{}' is not loopback; STATIC's control plane is loopback-only",
                self.config.control.bind_address
            );
        }
        let addr = SocketAddr::from((bind_ip, control_port(self.config.listener.bind_port)));
        let listener = TcpListener::bind(addr).await?;
        if self.mode == ControlMode::Control {
            self.ready.store(true, Ordering::SeqCst);
        }
        tracing::info!(%addr, "STATIC control plane online");

        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let ready = Arc::clone(&self.ready);
        let state = ControlState {
            config: self.config,
            control_token: self.control_token,
            mode: self.mode,
            profile_store: self.profile_store,
            ready,
            shutdown_tx: self.shutdown_tx,
        };

        let app = Router::new()
            .route("/status", get(get_status))
            .route("/ca/status", get(get_ca_status))
            .route("/ca/init", post(post_ca_init))
            .route("/stop", post(post_stop))
            .route("/telemetry/snapshot", get(get_telemetry_snapshot))
            .route("/profiles/catalog", get(get_profile_catalog))
            .route("/profiles/active", get(get_active_profile))
            .route("/profiles/select", post(post_profile_select))
            .route("/profiles/rotate", post(post_profile_rotate))
            .route("/profiles/validate", post(post_profile_validate))
            .with_state(state)
            .layer(middleware::from_fn(move |request, next| {
                require_local_control_request(addr.port(), request, next)
            }));

        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                while shutdown_rx.changed().await.is_ok() {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            })
            .await?;

        self.ready.store(false, Ordering::SeqCst);

        Ok(())
    }
}

pub fn control_port(bind_port: u16) -> u16 {
    bind_port.saturating_add(2)
}

fn local_control_headers(headers: &HeaderMap, port: u16) -> bool {
    let mut hosts = headers.get_all(header::HOST).iter();
    let Some(authority) = hosts
        .next()
        .and_then(|host| host.to_str().ok())
        .and_then(|host| host.parse::<Authority>().ok())
    else {
        return false;
    };
    let hostname = authority.host();
    if hosts.next().is_some()
        || authority.as_str().contains('@')
        || !authority
            .port_u16()
            .map_or(port == 80 && authority.as_str() == hostname, |value| {
                value == port
            })
        || !(hostname.eq_ignore_ascii_case("localhost")
            || hostname
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback()))
    {
        return false;
    }
    let mut origins = headers.get_all(header::ORIGIN).iter();
    if let Some(origin) = origins.next() {
        let expected = format!("http://{authority}");
        return origins.next().is_none() && origin.to_str().is_ok_and(|value| value == expected);
    }
    true
}

async fn require_local_control_request(
    port: u16,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    if !local_control_headers(request.headers(), port) {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(next.run(request).await)
}

const MAX_CONTROL_TOKEN_BYTES: u64 = 4096;

fn control_token_path(config: &StaticConfig) -> std::path::PathBuf {
    config
        .control
        .token_path
        .clone()
        .unwrap_or_else(|| managed_control_token_path().to_path_buf())
}

#[cfg(windows)]
#[path = "token_acl.rs"]
pub(crate) mod token_acl;

fn read_control_token(path: &Path) -> Result<Option<String>> {
    let link_metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to inspect control token {}", path.display()))
        }
    };
    if link_metadata.file_type().is_symlink() {
        bail!("control token path {} is a symbolic link", path.display());
    }
    if !link_metadata.is_file() {
        bail!(
            "control token path {} is not a regular file",
            path.display()
        );
    }
    if link_metadata.len() > MAX_CONTROL_TOKEN_BYTES {
        bail!(
            "control token file {} exceeds the {} byte limit",
            path.display(),
            MAX_CONTROL_TOKEN_BYTES
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

        let mode = link_metadata.mode() & 0o777;
        if mode & 0o077 != 0 {
            bail!(
                "control token file {} mode {:o} grants group/other access",
                path.display(),
                mode
            );
        }
        if link_metadata.uid() != unsafe { libc::geteuid() } {
            bail!(
                "control token file {} is not owned by the current user",
                path.display()
            );
        }
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .with_context(|| format!("failed to open control token {}", path.display()))?;
        return read_open_control_token(&mut file, path);
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        let mut file = OpenOptions::new().read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
        token_acl::check(&file)?;
        read_open_control_token(&mut file, path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let mut file = OpenOptions::new()
            .read(true)
            .open(path)
            .with_context(|| format!("failed to open control token {}", path.display()))?;
        read_open_control_token(&mut file, path)
    }
}

fn read_open_control_token(file: &mut File, path: &Path) -> Result<Option<String>> {
    let metadata = file
        .metadata()
        .with_context(|| format!("failed to inspect opened control token {}", path.display()))?;
    if !metadata.is_file() {
        bail!(
            "opened control token path {} is not a regular file",
            path.display()
        );
    }
    if metadata.len() > MAX_CONTROL_TOKEN_BYTES {
        bail!(
            "control token file {} exceeds the {} byte limit",
            path.display(),
            MAX_CONTROL_TOKEN_BYTES
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        let mode = metadata.mode() & 0o777;
        if mode & 0o077 != 0 {
            bail!(
                "opened control token file {} mode {:o} grants group/other access",
                path.display(),
                mode
            );
        }
        if metadata.uid() != unsafe { libc::geteuid() } {
            bail!(
                "opened control token file {} is not owned by the current user",
                path.display()
            );
        }
    }

    let mut raw = String::new();
    file.take(MAX_CONTROL_TOKEN_BYTES + 1)
        .read_to_string(&mut raw)
        .with_context(|| format!("failed to read control token {}", path.display()))?;
    let token = raw.trim().to_owned();
    if token.is_empty() {
        bail!("control token file {} is empty", path.display());
    }
    if !token.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) {
        bail!(
            "control token file {} contains whitespace or control bytes",
            path.display()
        );
    }
    Ok(Some(token))
}

fn ensure_control_token_parent(path: &Path) -> Result<&Path> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).with_context(|| {
        format!(
            "failed to create control token directory {}",
            parent.display()
        )
    })?;
    let metadata = fs::symlink_metadata(parent).with_context(|| {
        format!(
            "failed to inspect control token directory {}",
            parent.display()
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!(
            "control token parent {} is not a real directory",
            parent.display()
        );
    }
    Ok(parent)
}

fn new_control_token() -> String {
    use rand::RngCore;

    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn random_temporary_token_path(parent: &Path) -> std::path::PathBuf {
    use rand::RngCore;

    let mut random = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut random);
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    parent.join(format!(
        ".control-token.{}.{}.tmp",
        std::process::id(),
        suffix
    ))
}

fn create_temporary_control_token_from<F>(mut next_path: F) -> Result<(std::path::PathBuf, File)>
where
    F: FnMut() -> std::path::PathBuf,
{
    for _ in 0..16 {
        let path = next_path();
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
            options.custom_flags(libc::O_CLOEXEC);
        }
        #[cfg(windows)]
        let created = token_acl::create(&path);
        #[cfg(not(windows))]
        let created = options.open(&path);
        match created {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "failed to create temporary control token {}",
                        path.display()
                    )
                })
            }
        }
    }
    Err(anyhow!(
        "could not create a unique control token temporary file"
    ))
}

fn create_temporary_control_token(parent: &Path) -> Result<(std::path::PathBuf, File)> {
    create_temporary_control_token_from(|| random_temporary_token_path(parent))
}

fn publish_control_token(path: &Path, token: &str) -> Result<()> {
    let parent = ensure_control_token_parent(path)?;
    let (temporary, mut file) = create_temporary_control_token(parent)?;
    if let Err(error) = (|| -> Result<()> {
        writeln!(file, "{token}")?;
        file.sync_all()?;
        Ok(())
    })() {
        drop(file);
        let _ = fs::remove_file(&temporary);
        return Err(error).with_context(|| {
            format!(
                "failed to persist temporary control token {}",
                temporary.display()
            )
        });
    }
    drop(file);

    #[cfg(unix)]
    let publish_result = fs::hard_link(&temporary, path);
    #[cfg(windows)]
    let publish_result = {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::MoveFileExW;

        let from: Vec<u16> = temporary
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let to: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), 0) } != 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    };

    if let Err(error) = publish_result {
        let _ = fs::remove_file(&temporary);
        if error.kind() == std::io::ErrorKind::AlreadyExists || path.exists() {
            return Ok(());
        }
        return Err(error)
            .with_context(|| format!("failed to publish control token {}", path.display()));
    }

    #[cfg(unix)]
    {
        let _ = fs::remove_file(&temporary);
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .with_context(|| {
                format!(
                    "control token published at {} but its directory could not be synced",
                    path.display()
                )
            })?;
    }
    Ok(())
}

fn load_control_token(config: &StaticConfig) -> Result<String> {
    let path = control_token_path(config);
    if let Some(token) = read_control_token(&path)? {
        return Ok(token);
    }

    let token = new_control_token();
    publish_control_token(&path, &token)?;
    read_control_token(&path)?.ok_or_else(|| {
        anyhow!(
            "control token disappeared after publication at {}",
            path.display()
        )
    })
}

fn require_control_auth(
    headers: &HeaderMap,
    state: &ControlState,
) -> Result<(), (StatusCode, String)> {
    let mut tokens = headers.get_all("X-404-Control-Token").iter();
    let presented = tokens
        .next()
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| (StatusCode::FORBIDDEN, "missing control token".to_string()))?;

    let expected = state.control_token.as_bytes();
    let given = presented.as_bytes();
    let difference = expected
        .iter()
        .zip(given)
        .fold(0, |difference, (a, b)| difference | (a ^ b));
    if tokens.next().is_none() && expected.len() == given.len() && difference == 0 {
        Ok(())
    } else {
        Err((StatusCode::FORBIDDEN, "invalid control token".to_string()))
    }
}

async fn get_status(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<StatusResponse>, (StatusCode, String)> {
    require_control_auth(&headers, &state)?;
    Ok(Json(StatusResponse {
        mode: state.mode,
        ready: state.ready.load(Ordering::SeqCst),
    }))
}

async fn get_ca_status(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<CaStatusResponse>, (StatusCode, String)> {
    require_control_auth(&headers, &state)?;
    let cert_path = managed_ca_cert_path();
    let cert_pem = if cert_path.exists() {
        current_ca_certificate_pem(&state.config.tls).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to read CA certificate: {e}"),
            )
        })?
    } else {
        String::new()
    };
    Ok(Json(CaStatusResponse {
        cert_path: cert_path.to_string_lossy().to_string(),
        exists: cert_path.exists(),
        cert_pem,
    }))
}

async fn post_ca_init(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<CaStatusResponse>, (StatusCode, String)> {
    require_control_auth(&headers, &state)?;
    if !managed_ca_cert_path().exists() {
        initialize_ca_material(&state.config.tls).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to init CA: {e}"),
            )
        })?;
    }

    let cert_path = managed_ca_cert_path();
    let cert_pem = current_ca_certificate_pem(&state.config.tls).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to read CA certificate: {e}"),
        )
    })?;
    Ok(Json(CaStatusResponse {
        cert_path: cert_path.to_string_lossy().to_string(),
        exists: cert_path.exists(),
        cert_pem,
    }))
}

async fn post_stop(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<StopResponse>, (StatusCode, String)> {
    require_control_auth(&headers, &state)?;
    let _ = state.shutdown_tx.send(true);
    Ok(Json(StopResponse { stopping: true }))
}

async fn get_telemetry_snapshot(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<TelemetrySnapshotResponse>, (StatusCode, String)> {
    require_control_auth(&headers, &state)?;
    Ok(Json(TelemetrySnapshotResponse {
        events: telemetry::snapshot(),
    }))
}

async fn get_profile_catalog(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<ProfileCatalogResponse>, (StatusCode, String)> {
    require_control_auth(&headers, &state)?;
    Ok(Json(ProfileCatalogResponse {
        active_profile: state.profile_store.active_profile(),
        profiles: state.profile_store.catalog(),
    }))
}

async fn get_active_profile(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<ActiveProfileResponse>, (StatusCode, String)> {
    require_control_auth(&headers, &state)?;
    Ok(Json(ActiveProfileResponse {
        active_profile: state.profile_store.active_profile(),
    }))
}

async fn post_profile_rotate(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<StatusCode, (StatusCode, String)> {
    require_control_auth(&headers, &state)?;
    state.profile_store.rotate_session().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "rotation failed, previous session retained".to_owned()))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn post_profile_select(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Json(request): Json<ProfileSelectionRequest>,
) -> Result<Json<ProfileSelectionResponse>, (StatusCode, String)> {
    require_control_auth(&headers, &state)?;
    let active_profile = state
        .profile_store
        .select_profile(&request.profile)
        .map_err(|err| (StatusCode::BAD_REQUEST, err.to_string()))?;
    Ok(Json(ProfileSelectionResponse { active_profile }))
}

async fn post_profile_validate(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Json(request): Json<ProfileValidationRequest>,
) -> Result<Json<ProfileValidationResponse>, (StatusCode, String)> {
    require_control_auth(&headers, &state)?;
    Ok(Json(ProfileValidationResponse {
        warnings: validate_profile_coherence(&request.profile),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn config_with_token_path(path: PathBuf) -> StaticConfig {
        let mut config = StaticConfig::default_for_cli(PathBuf::from("profiles"));
        config.control.token_path = Some(path);
        config
    }

    #[test]
    fn control_authority_and_origin_must_match_the_loopback_endpoint() {
        for (host, origin, allowed) in [
            ("localhost:4042", None, true),
            ("127.0.0.1:4042", Some("http://127.0.0.1:4042"), true),
            ("[::1]:4042", Some("http://[::1]:4042"), true),
            ("untrusted.example:4042", None, false),
            ("localhost:4040", None, false),
            ("untrusted.example@localhost:4042", None, false),
            ("localhost:4042", Some("http://127.0.0.1:4042"), false),
            ("localhost:4042", Some("https://example.test"), false),
            ("localhost:4042", Some("null"), false),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, host.parse().unwrap());
            if let Some(origin) = origin {
                headers.insert(header::ORIGIN, origin.parse().unwrap());
            }
            assert_eq!(
                local_control_headers(&headers, 4042),
                allowed,
                "{host} {origin:?}"
            );
            headers.append(header::HOST, host.parse().unwrap());
            assert!(!local_control_headers(&headers, 4042));
        }
        assert!(!local_control_headers(&HeaderMap::new(), 4042));
    }

    #[test]
    fn missing_token_file_is_generated_once_and_reused() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("control-token");
        let config = config_with_token_path(path.clone());

        let first = load_control_token(&config).expect("generate token");
        assert_eq!(first.len(), 64);
        assert!(first.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_eq!(load_control_token(&config).expect("reuse token"), first);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(path).expect("metadata").permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn inherited_dacl_and_multiple_links_refuse_without_replacing_token() {
        let dir = tempfile::tempdir().unwrap();
        let inherited = dir.path().join("inherited");
        fs::write(&inherited, "fixture-only").unwrap();
        assert!(load_control_token(&config_with_token_path(inherited.clone())).is_err());
        assert_eq!(fs::read_to_string(inherited).unwrap(), "fixture-only");

        let private = dir.path().join("private");
        drop(token_acl::create(&private).unwrap());
        fs::write(&private, "fixture-only").unwrap();
        fs::hard_link(&private, dir.path().join("alias")).unwrap();
        assert!(load_control_token(&config_with_token_path(private.clone())).is_err());
        assert_eq!(fs::read_to_string(private).unwrap(), "fixture-only");
    }

    #[test]
    fn valid_existing_token_is_never_overwritten() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("control-token");
        #[cfg(windows)]
        drop(token_acl::create(&path).expect("private token"));
        fs::write(&path, "operator-chosen\n").expect("write token");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        let config = config_with_token_path(path.clone());

        assert_eq!(
            load_control_token(&config).expect("read token"),
            "operator-chosen"
        );
        assert_eq!(
            fs::read_to_string(path).expect("read unchanged"),
            "operator-chosen\n"
        );
    }

    #[test]
    fn empty_existing_token_refuses_without_replacement() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("control-token");
        #[cfg(windows)]
        drop(token_acl::create(&path).expect("private token"));
        fs::write(&path, "").expect("write empty token");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        }

        let error = load_control_token(&config_with_token_path(path.clone()))
            .expect_err("empty token must refuse");
        assert!(error.to_string().contains("empty"));
        assert_eq!(fs::metadata(path).expect("metadata").len(), 0);
    }

    #[test]
    fn non_file_existing_path_refuses() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("control-token");
        fs::create_dir(&path).expect("mkdir");

        let error = load_control_token(&config_with_token_path(path.clone()))
            .expect_err("directory token path must refuse");
        assert!(error.to_string().contains("regular file"));
        assert!(path.is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn insecure_existing_token_refuses_without_remediation() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("control-token");
        fs::write(&path, "visible-token\n").expect("write token");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");

        let error = load_control_token(&config_with_token_path(path.clone()))
            .expect_err("insecure token mode must refuse");
        assert!(error.to_string().contains("grants group/other access"));
        assert_eq!(
            fs::metadata(&path).expect("metadata").permissions().mode() & 0o777,
            0o644
        );
    }

    #[cfg(unix)]
    #[test]
    fn symbolic_link_token_refuses_without_following_it() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().expect("tempdir");
        let target = directory.path().join("foreign-token");
        let link = directory.path().join("control-token");
        fs::write(&target, "foreign\n").expect("write target");
        symlink(&target, &link).expect("symlink");

        let error = load_control_token(&config_with_token_path(link))
            .expect_err("symlink token must refuse");
        assert!(error.to_string().contains("symbolic link"));
        assert_eq!(
            fs::read_to_string(target).expect("read target"),
            "foreign\n"
        );
    }

    #[test]
    fn concurrent_first_start_converges_without_overwrite() {
        use std::sync::Barrier;

        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("control-token");
        let barrier = Arc::new(Barrier::new(8));
        let mut joins = Vec::new();
        for _ in 0..8 {
            let config = config_with_token_path(path.clone());
            let barrier = Arc::clone(&barrier);
            joins.push(std::thread::spawn(move || {
                barrier.wait();
                load_control_token(&config).expect("concurrent token load")
            }));
        }
        let tokens: Vec<String> = joins
            .into_iter()
            .map(|join| join.join().expect("thread join"))
            .collect();
        assert!(tokens.iter().all(|token| token == &tokens[0]));
        assert_eq!(
            fs::read_to_string(path).expect("persisted token").trim(),
            tokens[0]
        );
    }

    #[test]
    fn temporary_token_create_new_collision_retries() {
        let directory = tempfile::tempdir().expect("tempdir");
        let occupied = directory.path().join(".control-token.occupied.tmp");
        let free = directory.path().join(".control-token.free.tmp");
        fs::write(&occupied, "occupied").expect("occupy first candidate");
        let candidates = std::cell::RefCell::new(vec![occupied.clone(), free.clone()]);
        let (path, file) =
            create_temporary_control_token_from(|| candidates.borrow_mut().remove(0))
                .expect("retry collision");
        drop(file);

        assert_eq!(path, free);
        assert_eq!(fs::read_to_string(occupied).expect("occupied"), "occupied");
    }
}
