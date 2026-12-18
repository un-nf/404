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

use std::{future::poll_fn, pin::Pin};

use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use http::header::{HeaderValue, CONTENT_LENGTH, HOST};
mod wire;
use crate::{
    proxy::{BodyBuffer, Flow, RequestParts, ResponseParts},
    tls::profiles::{Http2Plan, ProfileTlsVersion, TlsClientPlan, TlsExtensionPlan},
};
use btls::ssl::{ExtensionType, KeyShare, SslVersion};
use http2::frame::{PseudoId, PseudoOrder, SettingId, SettingsOrder, StreamDependency, StreamId};
use wire::send_request;
pub use wire::{DirectOriginFetcher, WireResponse};

#[derive(Debug, Clone)]
pub struct OriginTarget {
    pub host: String,
    pub port: u16,
}

impl OriginTarget {
    pub fn new(host: String, port: u16) -> Self {
        Self { host, port }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UpstreamMode {
    Http1Only,
    PreferHttp2,
}

#[derive(Debug)]
pub struct OriginResponse {
    pub response: ResponseParts,
    pub upstream_protocol: String,
}

#[derive(Debug)]
pub struct StreamingOriginResponse {
    pub response: WireResponse,
    pub upstream_protocol: String,
}

#[async_trait]
pub trait OriginFetcher: Send + Sync {
    async fn fetch(
        &self,
        flow: &Flow,
        target: &OriginTarget,
        tls_plan: Option<TlsClientPlan>,
        mode: UpstreamMode,
    ) -> Result<OriginResponse>;

    async fn fetch_streaming(
        &self,
        flow: &Flow,
        target: &OriginTarget,
        tls_plan: Option<TlsClientPlan>,
        mode: UpstreamMode,
    ) -> Result<StreamingOriginResponse>;
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TransportClientKey {
    session: uuid::Uuid,
    is_https: bool,
    mode: UpstreamMode,
    tls_plan: Option<TlsClientPlan>,
}

impl TransportClientKey {
    fn new(
        request: &RequestParts,
        tls_plan: Option<&TlsClientPlan>,
        mode: UpstreamMode,
        session: uuid::Uuid,
    ) -> Self {
        Self {
            session,
            is_https: request.uri.scheme_str() != Some("http"),
            mode,
            tls_plan: tls_plan.cloned(),
        }
    }
}

#[async_trait]
impl OriginFetcher for DirectOriginFetcher {
    async fn fetch(
        &self,
        flow: &Flow,
        target: &OriginTarget,
        tls_plan: Option<TlsClientPlan>,
        mode: UpstreamMode,
    ) -> Result<OriginResponse> {
        attempt_fetch(
            self,
            flow,
            target,
            tls_plan.as_ref(),
            mode,
            self.max_response_body_bytes,
        )
        .await
    }

    async fn fetch_streaming(
        &self,
        flow: &Flow,
        target: &OriginTarget,
        tls_plan: Option<TlsClientPlan>,
        mode: UpstreamMode,
    ) -> Result<StreamingOriginResponse> {
        attempt_fetch_streaming(self, flow, target, tls_plan.as_ref(), mode).await
    }
}

async fn attempt_fetch(
    fetcher: &DirectOriginFetcher,
    flow: &Flow,
    target: &OriginTarget,
    tls_plan: Option<&TlsClientPlan>,
    mode: UpstreamMode,
    max_response_body_bytes: usize,
) -> Result<OriginResponse> {
    let response = send_request(fetcher, flow, target, tls_plan, mode).await?;

    let upstream_protocol = negotiated_protocol_label(response.version());
    let response = response_into_parts(response, max_response_body_bytes).await?;

    Ok(OriginResponse {
        response,
        upstream_protocol,
    })
}

async fn attempt_fetch_streaming(
    fetcher: &DirectOriginFetcher,
    flow: &Flow,
    target: &OriginTarget,
    tls_plan: Option<&TlsClientPlan>,
    mode: UpstreamMode,
) -> Result<StreamingOriginResponse> {
    let response = send_request(fetcher, flow, target, tls_plan, mode).await?;
    let upstream_protocol = negotiated_protocol_label(response.version());

    Ok(StreamingOriginResponse {
        response,
        upstream_protocol,
    })
}

use btls::{
    ssl::{Ssl, SslConnector, SslMethod, SslOptions},
    x509::{
        store::{X509Store, X509StoreBuilder},
        X509,
    },
};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AlpnProtocol {
    HTTP1,
    HTTP2,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AlpsProtocol {
    HTTP2,
}

/// Offline catalog check. Builds real SSL and H2 configurations without a
/// socket, signing key, user browser, or persistent state.
pub fn preflight_profile(profile: &serde_json::Value) -> Result<usize> {
    use crate::tls::profiles::{plan_attempts_from_profile_with_alpn, validate_profile_coherence};
    let warnings = validate_profile_coherence(profile);
    anyhow::ensure!(
        warnings.is_empty(),
        "profile validation: {}",
        warnings.join(", ")
    );
    let plans = plan_attempts_from_profile_with_alpn(profile, uuid::Uuid::nil(), None, 33)?;
    anyhow::ensure!(
        (1..=32).contains(&plans.len()),
        "expected 1 to 32 TLS variants"
    );
    for plan in &plans {
        origin_ssl(
            "validation.invalid",
            Some(plan),
            UpstreamMode::PreferHttp2,
            trust_store()?,
        )
        .with_context(|| format!("TLS variant {}", plan.variant_id()))?;
        if let Some(h2) = plan.http2() {
            build_http2_config(h2)?;
        }
    }
    Ok(plans.len())
}

fn trust_store() -> Result<&'static X509Store> {
    static STORE: once_cell::sync::OnceCell<X509Store> = once_cell::sync::OnceCell::new();
    STORE.get_or_try_init(|| {
        let mut builder = X509StoreBuilder::new()?;
        for root in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
            builder.add_cert(X509::from_der(root.as_ref())?)?;
        }
        Ok(builder.build())
    })
}

fn origin_ssl(
    host: &str,
    plan: Option<&TlsClientPlan>,
    mode: UpstreamMode,
    roots: &X509Store,
) -> Result<Ssl> {
    anyhow::ensure!(
        !host.is_empty() && !host.contains('\0'),
        "invalid origin name"
    );
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    builder.set_cert_store_ref(roots);
    builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    let alpn = plan
        .map(|p| select_alpn(p, mode))
        .unwrap_or_else(|| vec![AlpnProtocol::HTTP1]);
    let mut wire = Vec::new();
    for proto in &alpn {
        wire.extend_from_slice(match proto {
            AlpnProtocol::HTTP1 => b"\x08http/1.1".as_slice(),
            AlpnProtocol::HTTP2 => b"\x02h2".as_slice(),
        });
    }
    builder.set_alpn_protos(&wire)?;
    if let Some(p) = plan {
        anyhow::ensure!(
            p.supported_groups()
                .iter()
                .all(|g| to_direct_curve_name(g).is_some())
                && p.key_share_order()
                    .iter()
                    .all(|g| to_direct_key_share(g).is_some()),
            "unsupported TLS group or key share"
        );
        anyhow::ensure!(
            p.alpn_protocols()
                .iter()
                .any(|s| s == "http/1.1" || (mode != UpstreamMode::Http1Only && s == "h2")),
            "no compatible application protocol"
        );
        if let Some(min) = p.min_tls_version() {
            builder.set_min_proto_version(Some(to_direct_tls_version(min)))?;
        }
        builder.set_max_proto_version(p.max_tls_version().map(to_direct_tls_version))?;
        if !p.session_ticket() {
            builder.set_options(SslOptions::NO_TICKET);
        }
        if !p.psk_dhe_ke() {
            builder.set_options(SslOptions::NO_PSK_DHE_KE);
        }
        if !p.renegotiation() {
            builder.set_options(SslOptions::NO_RENEGOTIATION);
        }
        if p.enable_ocsp_stapling() {
            builder.enable_ocsp_stapling();
        }
        if p.enable_signed_cert_timestamps() {
            builder.enable_signed_cert_timestamps();
        }
        if let Some(v) = p.grease_enabled() {
            builder.set_grease_enabled(v);
        }
        if let Some(v) = p.record_size_limit() {
            builder.set_record_size_limit(v);
        }
        if let Some(v) = p.delegated_credentials() {
            builder.set_delegated_credentials(v)?;
        }
        builder.set_preserve_tls13_cipher_list(p.preserve_tls13_cipher_list());
        if let Some(v) = cipher_list(p) {
            builder
                .set_strict_cipher_list(&v)
                .context("profile cipher list")?;
        }
        if let Some(v) = sigalgs_list(p) {
            builder.set_sigalgs_list(&v).context("profile signatures")?;
        }
        if let Some(v) = tls_curves_list(p) {
            builder.set_curves_list(&v).context("profile groups")?;
        }
        let (order, unsupported) = to_direct_extension_permutation(p.extension_sequence());
        anyhow::ensure!(
            unsupported.is_empty(),
            "unsupported TLS extensions: {unsupported:?}"
        );
        if !order.is_empty() {
            builder
                .set_extension_permutation(&order)
                .context("profile extension order")?;
        }
        if let Some(v) = p.permute_extensions() {
            builder.set_permute_extensions(v);
        }
    }
    let mut ssl = builder.build().configure()?.into_ssl(host)?;
    if let Some(p) = plan {
        ssl.set_enable_ech_grease(p.enable_ech_grease());
        if let Some(v) = tls_key_shares(p) {
            ssl.set_client_key_shares(&v)?;
        }
        if let Some((_, new)) = select_alps(p.extension_sequence(), &alpn) {
            ssl.add_application_settings(b"h2")?;
            ssl.set_alps_use_new_codepoint(new);
        }
    }
    Ok(ssl)
}

fn build_http2_config(plan: &Http2Plan) -> Result<http2::client::Builder> {
    anyhow::ensure!(
        plan.pseudo_header_order
            .iter()
            .all(|n| to_direct_pseudo_id(n).is_some())
            && plan
                .settings_order
                .iter()
                .all(|n| to_direct_setting_id(n).is_some()),
        "unknown HTTP/2 order entry"
    );
    let mut builder = http2::client::Builder::new();
    anyhow::ensure!(
        plan.adaptive_window != Some(true),
        "adaptive H2 overrides the fixed catalog windows"
    );
    anyhow::ensure!(
        plan.initial_stream_id
            .is_none_or(|n| n % 2 == 1 && n <= 0x7fffffff)
            && plan
                .max_frame_size
                .is_none_or(|n| (16384..=16777215).contains(&n))
            && plan.initial_window_size.is_none_or(|n| n <= 0x7fffffff)
            && plan
                .initial_connection_window_size
                .is_none_or(|n| n <= 0x7fffffff)
            && plan
                .max_send_buffer_size
                .is_none_or(|n| n > 0 && n <= u32::MAX as usize),
        "invalid HTTP/2 limits"
    );
    if let Some(v) = plan.initial_stream_id {
        builder.initial_stream_id(v);
    }
    if let Some(v) = plan.initial_connection_window_size {
        builder.initial_connection_window_size(v);
    }
    if let Some(v) = plan.initial_max_send_streams {
        builder.initial_max_send_streams(v);
    }
    if let Some(v) = plan.header_table_size {
        builder.header_table_size(v);
    }
    if let Some(v) = plan.max_concurrent_streams {
        builder.max_concurrent_streams(v);
    }
    if let Some(v) = plan.initial_window_size {
        builder.initial_window_size(v);
    }
    if let Some(v) = plan.max_frame_size {
        builder.max_frame_size(v);
    }
    if let Some(v) = plan.max_header_list_size {
        builder.max_header_list_size(v);
    }
    if let Some(v) = plan.enable_push {
        builder.enable_push(v);
    }
    if let Some(v) = plan.enable_connect_protocol {
        builder.enable_connect_protocol(v);
    }
    if let Some(v) = plan.no_rfc7540_priorities {
        builder.no_rfc7540_priorities(v);
    }
    if let Some(v) = plan.max_concurrent_reset_streams {
        builder.max_concurrent_reset_streams(v);
    }
    if let Some(v) = plan.max_pending_accept_reset_streams {
        builder.max_pending_accept_reset_streams(v);
    }
    if let Some(v) = plan.max_send_buffer_size {
        builder.max_send_buffer_size(v);
    }
    if let Some(dep) = plan.headers_stream_dependency.as_ref() {
        builder.headers_stream_dependency(to_direct_stream_dependency(dep));
    }
    if !plan.pseudo_header_order.is_empty() {
        builder.headers_pseudo_order(
            to_direct_pseudo_order(&plan.pseudo_header_order)
                .context("invalid pseudo header order")?,
        );
    }
    if !plan.settings_order.is_empty() {
        builder.settings_order(
            to_direct_settings_order(&plan.settings_order).context("invalid SETTINGS order")?,
        );
    }
    Ok(builder)
}

pub(super) async fn websocket_upgrade(
    flow: &Flow,
    target: &OriginTarget,
    plan: Option<&TlsClientPlan>,
) -> Result<WireResponse> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use rand::RngCore;
    let mut headers = upstream_headers(
        &flow.request,
        &target.host,
        target.port,
        UpstreamMode::Http1Only,
    );
    headers.insert("connection", HeaderValue::from_static("Upgrade"));
    headers.insert("upgrade", HeaderValue::from_static("websocket"));
    headers.insert("sec-websocket-version", HeaderValue::from_static("13"));
    if !headers.contains_key("sec-websocket-key") {
        anyhow::ensure!(
            flow.request.method == http::Method::CONNECT,
            "missing WebSocket key"
        );
        let mut nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        headers.insert(
            "sec-websocket-key",
            HeaderValue::from_str(&STANDARD.encode(nonce))?,
        );
    }
    let key = headers["sec-websocket-key"].to_str()?;
    anyhow::ensure!(STANDARD.decode(key)?.len() == 16, "invalid WebSocket key");
    // RFC 6455 requires this digest for the Upgrade challenge.
    use aws_lc_rs::digest::{digest, SHA1_FOR_LEGACY_USE_ONLY};
    let challenge = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let expected = STANDARD.encode(digest(&SHA1_FOR_LEGACY_USE_ONLY, challenge.as_bytes()));
    let mut request = flow.request.clone();
    let path = request
        .uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    request.uri = path.parse()?;
    request.method = http::Method::GET;
    request.body = BodyBuffer::default();
    headers.remove(CONTENT_LENGTH);
    let response = wire::upgrade_request(&request, target, plan, headers).await?;
    if response.status() == http::StatusCode::SWITCHING_PROTOCOLS {
        anyhow::ensure!(
            response
                .headers()
                .get("sec-websocket-accept")
                .and_then(|v| v.to_str().ok())
                == Some(expected.as_str()),
            "WebSocket challenge mismatch"
        );
        anyhow::ensure!(
            response
                .headers()
                .get("upgrade")
                .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket")),
            "wrong upstream upgrade protocol"
        );
    }
    Ok(response)
}

fn origin_url(request: &RequestParts, target: &OriginTarget) -> String {
    let scheme = request.uri.scheme_str().unwrap_or("https");
    let host = if target.host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{}]", target.host)
    } else {
        target.host.clone()
    };
    let authority =
        if (target.port == 443 && scheme == "https") || (target.port == 80 && scheme == "http") {
            host
        } else {
            format!("{}:{}", host, target.port)
        };
    let path = request
        .uri
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("/");

    format!("{}://{}{}", scheme, authority, path)
}

const REQUEST_HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "proxy-connection",
    "keep-alive",
    "transfer-encoding",
    "upgrade",
    "proxy-authenticate",
    "proxy-authorization",
];

fn upstream_headers(
    request: &RequestParts,
    host: &str,
    port: u16,
    mode: UpstreamMode,
) -> http::HeaderMap {
    let mut headers = request.headers.clone();

    for value in request.headers.get_all("connection") {
        for name in value.as_bytes().split(|b| *b == b',') {
            if let Ok(name) = http::HeaderName::from_bytes(name.trim_ascii()) {
                headers.remove(name);
            }
        }
    }
    headers.remove("trailer");
    headers.remove("te");
    for header in REQUEST_HOP_BY_HOP_HEADERS {
        headers.remove(*header);
    }

    reconcile_request_body_headers(&mut headers, request);

    if mode != UpstreamMode::Http1Only {
        headers.remove(HOST);
        return headers;
    }

    if headers.contains_key(HOST) {
        return headers;
    }

    let host_value = if port == 80 || port == 443 {
        host.to_string()
    } else {
        format!("{}:{}", host, port)
    };

    match HeaderValue::from_str(&host_value) {
        Ok(value) => {
            headers.insert(HOST, value);
        }
        Err(err) => {
            tracing::warn!(host = %host_value, ?err, "failed to synthesize Host header for upstream request");
        }
    }

    headers
}

fn reconcile_request_body_headers(headers: &mut http::HeaderMap, request: &RequestParts) {
    if request.body.is_empty() {
        headers.remove(CONTENT_LENGTH);
        return;
    }

    match HeaderValue::from_str(&request.body.len().to_string()) {
        Ok(value) => {
            headers.insert(CONTENT_LENGTH, value);
        }
        Err(err) => {
            tracing::warn!(
                len = request.body.len(),
                ?err,
                "failed to normalize request Content-Length after body mutation"
            );
            headers.remove(CONTENT_LENGTH);
        }
    }
}

async fn buffer_response_body<B>(body: &mut B, max_response_body_bytes: usize) -> Result<BodyBuffer>
where
    B: http_body::Body<Data = Bytes> + Unpin,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let mut buffered = BodyBuffer::default();
    while let Some(frame) = poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await {
        let frame = frame.context("failed to buffer upstream response body")?;
        if let Ok(chunk) = frame.into_data() {
            buffered.push_bytes_limited(
                &chunk,
                max_response_body_bytes,
                "upstream response body",
            )?;
        }
    }
    Ok(buffered)
}

pub(super) async fn response_into_parts(
    mut response: WireResponse,
    max_response_body_bytes: usize,
) -> Result<ResponseParts> {
    let status = response.status();
    let version = response.version();
    if let Some(content_length) = response
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
    {
        if content_length > max_response_body_bytes {
            return Err(anyhow!(
                "upstream response body exceeds configured limit of {max_response_body_bytes} bytes"
            ));
        }
    }
    let headers = response.headers().clone();
    let body = buffer_response_body(&mut response, max_response_body_bytes).await?;

    Ok(ResponseParts {
        status,
        version,
        headers,
        body,
    })
}

fn negotiated_protocol_label(version: http::Version) -> String {
    match version {
        http::Version::HTTP_2 => "h2".to_string(),
        http::Version::HTTP_10 => "http/1.0".to_string(),
        _ => "http/1.1".to_string(),
    }
}

fn cipher_list(plan: &TlsClientPlan) -> Option<String> {
    if plan.cipher_suites().is_empty() {
        None
    } else {
        Some(plan.cipher_suites().join(":"))
    }
}

fn to_direct_tls_version(version: ProfileTlsVersion) -> SslVersion {
    match version {
        ProfileTlsVersion::Tls12 => SslVersion::TLS1_2,
        ProfileTlsVersion::Tls13 => SslVersion::TLS1_3,
    }
}

fn select_alpn(plan: &TlsClientPlan, mode: UpstreamMode) -> Vec<AlpnProtocol> {
    if mode == UpstreamMode::Http1Only {
        return vec![AlpnProtocol::HTTP1];
    }

    if plan
        .alpn_protocols()
        .iter()
        .any(|value| value.eq_ignore_ascii_case("h3"))
    {
        tracing::debug!(
            variant = plan.variant_id(),
            "profile requested h3 ALPN but the current outbound adapter only negotiates h2/http/1.1 over TCP"
        );
    }

    let has_h2 = plan
        .alpn_protocols()
        .iter()
        .any(|value| value.eq_ignore_ascii_case("h2"));
    let has_http1 = plan
        .alpn_protocols()
        .iter()
        .any(|value| value.eq_ignore_ascii_case("http/1.1"));

    match (has_h2, has_http1) {
        (true, false) => vec![AlpnProtocol::HTTP2],
        (true, true) => vec![AlpnProtocol::HTTP2, AlpnProtocol::HTTP1],
        _ => vec![AlpnProtocol::HTTP1],
    }
}

fn sigalgs_list(plan: &TlsClientPlan) -> Option<String> {
    if plan.signature_algorithms().is_empty() {
        None
    } else {
        Some(plan.signature_algorithms().join(":"))
    }
}

fn tls_curves_list(plan: &TlsClientPlan) -> Option<String> {
    let groups = if !plan.supported_groups().is_empty() {
        plan.supported_groups()
    } else {
        plan.key_share_order()
    };

    let curves = groups
        .iter()
        .filter_map(|group| to_direct_curve_name(group))
        .collect::<Vec<_>>();

    if curves.is_empty() {
        None
    } else {
        Some(curves.join(":"))
    }
}

fn tls_key_shares(plan: &TlsClientPlan) -> Option<Vec<KeyShare>> {
    let key_shares = plan
        .key_share_order()
        .iter()
        .filter_map(|group| to_direct_key_share(group))
        .collect::<Vec<_>>();

    if key_shares.is_empty() {
        None
    } else {
        Some(key_shares)
    }
}

fn select_alps(
    extension_sequence: &[TlsExtensionPlan],
    alpn: &[AlpnProtocol],
) -> Option<(Vec<AlpsProtocol>, bool)> {
    let application_settings = extension_sequence.iter().find(|extension| {
        extension
            .name()
            .eq_ignore_ascii_case("application_settings")
    });

    let Some(application_settings) = application_settings else {
        return None;
    };

    if !alpn.contains(&AlpnProtocol::HTTP2) {
        return None;
    }

    Some((
        vec![AlpsProtocol::HTTP2],
        matches!(
            application_settings.code().map(ExtensionType::from),
            Some(code) if code == ExtensionType::APPLICATION_SETTINGS
        ),
    ))
}

fn to_direct_extension_permutation(
    sequence: &[TlsExtensionPlan],
) -> (Vec<ExtensionType>, Vec<String>) {
    let mut mapped = Vec::new();
    let mut unsupported = Vec::new();

    for extension in sequence {
        match to_direct_extension_type(extension) {
            Some(extension_type) => mapped.push(extension_type),
            None if extension.name().eq_ignore_ascii_case("grease") => {}
            None => unsupported.push(extension.name().to_string()),
        }
    }

    (mapped, unsupported)
}

fn to_direct_extension_type(extension: &TlsExtensionPlan) -> Option<ExtensionType> {
    if extension.name().eq_ignore_ascii_case("grease") {
        return None;
    }

    if extension.name().eq_ignore_ascii_case("padding") {
        return Some(ExtensionType::PADDING);
    }

    if extension
        .name()
        .eq_ignore_ascii_case("application_settings")
    {
        return Some(ExtensionType::APPLICATION_SETTINGS);
    }

    if let Some(code) = extension.code() {
        return Some(ExtensionType::from(code));
    }

    match extension.name().to_ascii_lowercase().as_str() {
        "server_name" => Some(ExtensionType::SERVER_NAME),
        "extended_master_secret" => Some(ExtensionType::EXTENDED_MASTER_SECRET),
        "renegotiation_info" => Some(ExtensionType::RENEGOTIATE),
        "supported_groups" => Some(ExtensionType::SUPPORTED_GROUPS),
        "ec_point_formats" => Some(ExtensionType::EC_POINT_FORMATS),
        "session_ticket" => Some(ExtensionType::SESSION_TICKET),
        "application_layer_protocol_negotiation" => {
            Some(ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION)
        }
        "application_settings" => Some(ExtensionType::APPLICATION_SETTINGS),
        "status_request" => Some(ExtensionType::STATUS_REQUEST),
        "delegated_credential" | "delegated_credentials" => {
            Some(ExtensionType::DELEGATED_CREDENTIAL)
        }
        "signed_certificate_timestamp" | "certificate_timestamp" => {
            Some(ExtensionType::CERTIFICATE_TIMESTAMP)
        }
        "key_share" => Some(ExtensionType::KEY_SHARE),
        "supported_versions" => Some(ExtensionType::SUPPORTED_VERSIONS),
        "signature_algorithms" => Some(ExtensionType::SIGNATURE_ALGORITHMS),
        "psk_key_exchange_modes" => Some(ExtensionType::PSK_KEY_EXCHANGE_MODES),
        "record_size_limit" => Some(ExtensionType::RECORD_SIZE_LIMIT),
        "compress_certificate" | "certificate_compression" => Some(ExtensionType::CERT_COMPRESSION),
        "encrypted_client_hello" | "ech" => Some(ExtensionType::ENCRYPTED_CLIENT_HELLO),
        "padding" => Some(ExtensionType::PADDING),
        _ => None,
    }
}

fn to_direct_curve_name(name: &str) -> Option<&'static str> {
    match name.to_ascii_lowercase().as_str() {
        "x25519" => Some("X25519"),
        "secp256r1" | "p256" => Some("P-256"),
        "secp384r1" | "p384" => Some("P-384"),
        "secp521r1" | "p521" => Some("P-521"),
        "x25519mlkem768" => Some("X25519MLKEM768"),
        other => {
            tracing::debug!(curve = other, "unsupported direct curve in profile");
            None
        }
    }
}

fn to_direct_key_share(name: &str) -> Option<KeyShare> {
    match name.to_ascii_lowercase().as_str() {
        "x25519" => Some(KeyShare::X25519),
        "secp256r1" | "p256" => Some(KeyShare::P256),
        "secp384r1" | "p384" => Some(KeyShare::P384),
        "secp521r1" | "p521" => Some(KeyShare::P521),
        "x25519mlkem768" => Some(KeyShare::X25519_MLKEM768),
        other => {
            tracing::debug!(curve = other, "unsupported direct key share in profile");
            None
        }
    }
}

fn to_direct_stream_dependency(
    dependency: &crate::tls::profiles::Http2StreamDependencyPlan,
) -> StreamDependency {
    let stream_id = if dependency.stream_id == 0 {
        StreamId::ZERO
    } else {
        StreamId::from(dependency.stream_id)
    };

    StreamDependency::new(
        stream_id,
        dependency.weight.saturating_sub(1),
        dependency.exclusive,
    )
}

fn to_direct_pseudo_id(name: &str) -> Option<PseudoId> {
    match name.to_ascii_lowercase().as_str() {
        "method" => Some(PseudoId::Method),
        "scheme" => Some(PseudoId::Scheme),
        "authority" => Some(PseudoId::Authority),
        "path" => Some(PseudoId::Path),
        "protocol" => Some(PseudoId::Protocol),
        "status" => Some(PseudoId::Status),
        other => {
            tracing::debug!(
                pseudo = other,
                "unsupported direct pseudo-header id in profile"
            );
            None
        }
    }
}

fn to_direct_setting_id(name: &str) -> Option<SettingId> {
    match name.to_ascii_lowercase().as_str() {
        "header_table_size" => Some(SettingId::HeaderTableSize),
        "enable_push" => Some(SettingId::EnablePush),
        "max_concurrent_streams" => Some(SettingId::MaxConcurrentStreams),
        "initial_window_size" => Some(SettingId::InitialWindowSize),
        "max_frame_size" => Some(SettingId::MaxFrameSize),
        "max_header_list_size" => Some(SettingId::MaxHeaderListSize),
        "enable_connect_protocol" => Some(SettingId::EnableConnectProtocol),
        "no_rfc7540_priorities" => Some(SettingId::NoRfc7540Priorities),
        other => {
            tracing::debug!(
                setting = other,
                "unsupported direct HTTP/2 setting id in profile"
            );
            None
        }
    }
}

fn to_direct_pseudo_order(order: &[String]) -> Option<PseudoOrder> {
    if order.is_empty() {
        return None;
    }

    Some(
        PseudoOrder::builder()
            .extend(order.iter().filter_map(|name| to_direct_pseudo_id(name)))
            .build(),
    )
}

fn to_direct_settings_order(order: &[String]) -> Option<SettingsOrder> {
    if order.is_empty() {
        return None;
    }

    Some(
        SettingsOrder::builder()
            .extend(order.iter().filter_map(|name| to_direct_setting_id(name)))
            .build(),
    )
}

#[cfg(test)]
mod tests {
    use super::{
        buffer_response_body, build_http2_config, origin_url, plan_supports_h2_upstream,
        select_alpn, select_alps, tls_key_shares, to_direct_extension_permutation,
        to_direct_pseudo_id, to_direct_setting_id, to_direct_stream_dependency, upstream_headers,
        OriginTarget, TransportClientKey, UpstreamMode,
    };
    use super::{
        AlpnProtocol, AlpsProtocol, ExtensionType, KeyShare, PseudoId, SettingId, StreamDependency,
        StreamId,
    };
    use crate::proxy::{BodyBuffer, RequestParts};
    use crate::tls::profiles::{
        Http2Plan, Http2StreamDependencyPlan, TlsClientPlan, TlsExtensionPlan,
    };
    use bytes::Bytes;
    use http::header::{CONTENT_LENGTH, HOST};
    use http::{HeaderMap, HeaderValue, Method, Uri, Version};
    use http_body::{Body, Frame, SizeHint};
    use std::collections::VecDeque;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    #[derive(Default)]
    struct TestBody {
        frames: VecDeque<Result<Frame<Bytes>, std::io::Error>>,
    }

    impl TestBody {
        fn from_chunks(chunks: &[&[u8]]) -> Self {
            Self {
                frames: chunks
                    .iter()
                    .map(|chunk| Ok(Frame::data(Bytes::copy_from_slice(chunk))))
                    .collect(),
            }
        }
    }

    impl Body for TestBody {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Poll::Ready(self.get_mut().frames.pop_front())
        }

        fn is_end_stream(&self) -> bool {
            self.frames.is_empty()
        }

        fn size_hint(&self) -> SizeHint {
            SizeHint::default()
        }
    }

    #[test]
    fn shipped_plans_build_real_ssl_objects() {
        for raw in [
            include_str!("../../profiles/firefox-windows.json"),
            include_str!("../../profiles/chrome-windows.json"),
            include_str!("../../profiles/edge-windows.json"),
        ] {
            let profile = serde_json::from_str(raw).unwrap();
            let plans = crate::tls::profiles::plan_attempts_from_profile_with_alpn(
                &profile,
                uuid::Uuid::nil(),
                None,
                32,
            )
            .unwrap();
            assert!(!plans.is_empty());
            for plan in plans {
                for mode in [UpstreamMode::Http1Only, UpstreamMode::PreferHttp2] {
                    super::origin_ssl(
                        "origin.test",
                        Some(&plan),
                        mode,
                        super::trust_store().unwrap(),
                    )
                    .unwrap_or_else(|e| panic!("{}: {e:#}", plan.variant_id()));
                }
                if let Some(h2) = plan.http2() {
                    super::build_http2_config(h2).unwrap();
                }
            }
        }
    }

    fn sample_tls_plan(alpn: Vec<&str>) -> TlsClientPlan {
        TlsClientPlan::test_fixture(alpn.into_iter().map(str::to_string).collect())
    }

    #[test]
    fn select_alpn_prefers_http2_and_http11_only() {
        let plan = sample_tls_plan(vec!["h3", "h2", "http/1.1"]);

        assert_eq!(
            select_alpn(&plan, UpstreamMode::PreferHttp2),
            vec![AlpnProtocol::HTTP2, AlpnProtocol::HTTP1]
        );
        assert_eq!(
            select_alpn(&plan, UpstreamMode::Http1Only),
            vec![AlpnProtocol::HTTP1]
        );
    }

    #[test]
    fn plan_supports_h2_upstream_only_when_h2_is_advertised() {
        let h2_plan = TlsClientPlan::test_fixture(vec!["h2".into(), "http/1.1".into()]);
        let h1_plan = TlsClientPlan::test_fixture(vec!["http/1.1".into()]);

        assert!(plan_supports_h2_upstream(&h2_plan));
        assert!(!plan_supports_h2_upstream(&h1_plan));
    }

    #[tokio::test]
    async fn ambiguous_post_is_sent_once() {
        use super::{DirectOriginFetcher, OriginFetcher};
        use tokio::{
            io::AsyncReadExt,
            net::TcpListener,
            time::{timeout, Duration},
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = [0; 4096];
            let n = stream.read(&mut bytes).await.unwrap();
            assert!(bytes[..n].starts_with(b"POST "));
            drop(stream);
            assert!(timeout(Duration::from_millis(500), listener.accept())
                .await
                .is_err());
        });
        let mut flow = crate::proxy::flow::Flow::new(Default::default());
        flow.request.method = http::Method::POST;
        flow.request.uri = format!("http://127.0.0.1:{port}/write").parse().unwrap();
        let client = DirectOriginFetcher::new(1024);
        let target = OriginTarget::new("127.0.0.1".into(), port);
        assert!(client
            .fetch(&flow, &target, None, UpstreamMode::PreferHttp2)
            .await
            .is_err());
        server.await.unwrap();
    }

    #[test]
    fn http2_plan_type_remains_constructible_for_fetcher_tests() {
        let plan = Http2Plan {
            initial_stream_id: Some(1),
            initial_window_size: Some(65535),
            initial_connection_window_size: Some(1_048_576),
            initial_max_send_streams: Some(100),
            max_frame_size: Some(16384),
            max_header_list_size: Some(65536),
            header_table_size: Some(65536),
            enable_push: Some(false),
            enable_connect_protocol: Some(false),
            no_rfc7540_priorities: Some(false),
            max_concurrent_streams: Some(1000),
            max_concurrent_reset_streams: Some(8),
            max_pending_accept_reset_streams: Some(4),
            max_send_buffer_size: Some(131072),
            adaptive_window: Some(false),
            pseudo_header_order: vec![
                "method".into(),
                "path".into(),
                "authority".into(),
                "scheme".into(),
            ],
            settings_order: vec![
                "header_table_size".into(),
                "enable_push".into(),
                "max_concurrent_streams".into(),
                "initial_window_size".into(),
                "max_frame_size".into(),
                "max_header_list_size".into(),
                "enable_connect_protocol".into(),
                "no_rfc7540_priorities".into(),
            ],
            headers_stream_dependency: None,
        };

        assert_eq!(plan.initial_stream_id, Some(1));
    }

    #[test]
    fn direct_pseudo_and_setting_ids_map_from_profile_names() {
        assert_eq!(to_direct_pseudo_id("method"), Some(PseudoId::Method));
        assert_eq!(to_direct_pseudo_id("scheme"), Some(PseudoId::Scheme));
        assert_eq!(
            to_direct_setting_id("enable_connect_protocol"),
            Some(SettingId::EnableConnectProtocol)
        );
        assert_eq!(
            to_direct_setting_id("no_rfc7540_priorities"),
            Some(SettingId::NoRfc7540Priorities)
        );
    }

    #[test]
    fn stream_dependency_weight_maps_to_the_wire_value_expected_by_direct() {
        let dependency = Http2StreamDependencyPlan {
            stream_id: 0,
            weight: 220,
            exclusive: true,
        };

        assert_eq!(
            to_direct_stream_dependency(&dependency),
            StreamDependency::new(StreamId::ZERO, 219, true)
        );
    }

    #[test]
    fn build_http2_config_preserves_supported_direct_fields() {
        let plan = Http2Plan {
            initial_stream_id: Some(1),
            initial_window_size: Some(65535),
            initial_connection_window_size: Some(1_048_576),
            initial_max_send_streams: Some(100),
            max_frame_size: Some(16384),
            max_header_list_size: Some(65536),
            header_table_size: Some(65536),
            enable_push: Some(false),
            enable_connect_protocol: Some(true),
            no_rfc7540_priorities: Some(true),
            max_concurrent_streams: Some(1000),
            max_concurrent_reset_streams: Some(8),
            max_pending_accept_reset_streams: Some(4),
            max_send_buffer_size: Some(131072),
            adaptive_window: Some(false),
            pseudo_header_order: vec![
                "method".into(),
                "path".into(),
                "authority".into(),
                "scheme".into(),
            ],
            settings_order: vec![
                "header_table_size".into(),
                "enable_push".into(),
                "max_concurrent_streams".into(),
                "initial_window_size".into(),
                "max_frame_size".into(),
                "max_header_list_size".into(),
                "enable_connect_protocol".into(),
                "no_rfc7540_priorities".into(),
            ],
            headers_stream_dependency: None,
        };

        build_http2_config(&plan).unwrap();
        let mut invalid = plan;
        invalid.adaptive_window = Some(true);
        assert!(build_http2_config(&invalid).is_err());
        invalid.adaptive_window = None;
        invalid.max_frame_size = Some(1);
        assert!(build_http2_config(&invalid).is_err());
    }

    #[test]
    fn tls_key_shares_follow_profile_order() {
        let plan = sample_tls_plan(vec!["h2", "http/1.1"])
            .clone_with_alpn(vec!["h2".into(), "http/1.1".into()])
            .with_key_share_order(vec!["x25519".into(), "secp256r1".into()]);

        assert_eq!(
            tls_key_shares(&plan),
            Some(vec![KeyShare::X25519, KeyShare::P256])
        );
    }

    #[test]
    fn transport_client_key_changes_when_alpn_changes() {
        let request = RequestParts {
            method: Method::GET,
            uri: Uri::from_static("https://example.com/test"),
            version: Version::HTTP_11,
            headers: HeaderMap::new(),
            body: BodyBuffer::default(),
        };
        let plan = sample_tls_plan(vec!["h2", "http/1.1"]);
        let h1_only = plan.clone_with_alpn(vec!["http/1.1".into()]);

        assert_ne!(
            TransportClientKey::new(
                &request,
                Some(&plan),
                UpstreamMode::PreferHttp2,
                uuid::Uuid::nil()
            ),
            TransportClientKey::new(
                &request,
                Some(&h1_only),
                UpstreamMode::PreferHttp2,
                uuid::Uuid::nil()
            )
        );
    }

    #[test]
    fn tls_extension_sequence_maps_to_direct_permutation() {
        let (mapped, unsupported) = to_direct_extension_permutation(&[
            TlsExtensionPlan::from_parts(Some(0x6a6a), "grease"),
            TlsExtensionPlan::from_parts(Some(0x0000), "server_name"),
            TlsExtensionPlan::from_parts(Some(0x445c), "application_settings"),
            TlsExtensionPlan::from_parts(Some(0x0031), "post_handshake_auth"),
            TlsExtensionPlan::from_parts(Some(0xfe0d), "padding"),
        ]);

        assert_eq!(
            mapped,
            vec![
                ExtensionType::SERVER_NAME,
                ExtensionType::APPLICATION_SETTINGS,
                ExtensionType::from(0x0031),
                ExtensionType::PADDING,
            ]
        );
        assert!(unsupported.is_empty());
    }

    #[test]
    fn application_settings_enables_alps_for_selected_h2() {
        let alps = select_alps(
            &[TlsExtensionPlan::from_parts(
                Some(0x445c),
                "application_settings",
            )],
            &[AlpnProtocol::HTTP2, AlpnProtocol::HTTP1],
        )
        .expect("alps should be enabled when application_settings is requested");

        assert_eq!(alps.0, vec![AlpsProtocol::HTTP2]);
        assert!(!alps.1);
    }

    #[test]
    fn application_settings_does_not_enable_alps_for_http1_only() {
        let alps = select_alps(
            &[TlsExtensionPlan::from_parts(
                Some(0x445c),
                "application_settings",
            )],
            &[AlpnProtocol::HTTP1],
        );

        assert!(alps.is_none());
    }

    #[test]
    fn upstream_headers_recompute_content_length_after_body_mutation() {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("3"));
        headers.insert(HOST, HeaderValue::from_static("example.com"));

        let mut body = BodyBuffer::default();
        body.replace(b"hello world");

        let request = RequestParts {
            method: Method::POST,
            uri: Uri::from_static("https://example.com/session"),
            version: Version::HTTP_11,
            headers,
            body,
        };

        let normalized = upstream_headers(&request, "example.com", 443, UpstreamMode::Http1Only);

        assert_eq!(
            normalized
                .get(CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok()),
            Some("11")
        );
    }

    #[test]
    fn upstream_headers_drop_stale_content_length_for_empty_body() {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("99"));

        let request = RequestParts {
            method: Method::GET,
            uri: Uri::from_static("https://example.com/"),
            version: Version::HTTP_11,
            headers,
            body: BodyBuffer::default(),
        };

        let normalized = upstream_headers(&request, "example.com", 443, UpstreamMode::PreferHttp2);

        assert!(normalized.get(CONTENT_LENGTH).is_none());
    }

    #[tokio::test]
    async fn buffer_response_body_rejects_oversized_accumulated_frames() {
        let mut body = TestBody::from_chunks(&[b"abc", b"def"]);

        let err = buffer_response_body(&mut body, 5)
            .await
            .expect_err("oversized buffered body should fail");

        assert!(err
            .to_string()
            .contains("upstream response body exceeds configured limit"));
    }

    #[tokio::test]
    async fn buffer_response_body_accepts_in_limit_frames() {
        let mut body = TestBody::from_chunks(&[b"abc", b"de"]);

        let buffered = buffer_response_body(&mut body, 5)
            .await
            .expect("buffering should succeed");

        assert_eq!(buffered.as_bytes(), b"abcde");
    }

    #[test]
    fn origin_url_preserves_plain_http_scheme() {
        let request = RequestParts {
            method: Method::GET,
            uri: Uri::from_static("http://detectportal.firefox.com/canonical.html"),
            version: Version::HTTP_11,
            headers: HeaderMap::new(),
            body: BodyBuffer::default(),
        };

        let url = origin_url(
            &request,
            &OriginTarget::new("detectportal.firefox.com".to_string(), 80),
        );

        assert_eq!(url, "http://detectportal.firefox.com/canonical.html");
    }
}

pub fn plan_supports_h2_upstream(plan: &TlsClientPlan) -> bool {
    plan.alpn_protocols()
        .iter()
        .any(|value| value.eq_ignore_ascii_case("h2"))
}

#[cfg(test)]
mod handshake_tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
    use std::sync::Arc;
    use tokio::io::duplex;

    async fn negotiate(
        host: &str,
        trusted: bool,
        mode: UpstreamMode,
        raw: &str,
    ) -> Result<Vec<u8>> {
        crate::ensure_rustls_crypto_provider()?;
        let mut ca = rcgen::CertificateParams::default();
        ca.distinguished_name
            .push(rcgen::DnType::CommonName, "Fixture Trust Anchor");
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        let issuer = rcgen::Certificate::from_params(ca)?;
        let leaf = rcgen::generate_simple_self_signed(vec!["origin.test".into()])?;
        let mut server = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(
                    leaf.serialize_der_with_signer(&issuer)?,
                )],
                PrivatePkcs8KeyDer::from(leaf.serialize_private_key_der()).into(),
            )?;
        server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let mut roots = X509StoreBuilder::new()?;
        if trusted {
            roots.add_cert(X509::from_der(&issuer.serialize_der()?)?)?;
        }
        let profile = serde_json::from_str(raw)?;
        let plan = crate::tls::profiles::plan_from_profile(&profile, uuid::Uuid::nil())?.unwrap();
        let ssl = origin_ssl(host, Some(&plan), mode, &roots.build())?;
        let (client, server) = duplex(131072);
        let mut client = tokio_btls::SslStream::new(ssl, client)?;
        let handshake = tokio::spawn(acceptor.accept(server));
        Pin::new(&mut client).connect().await?;
        let accepted = handshake.await??;
        let alpn = client.ssl().selected_alpn_protocol().unwrap().to_vec();
        assert_eq!(accepted.get_ref().1.alpn_protocol(), Some(alpn.as_slice()));
        Ok(alpn)
    }

    #[tokio::test]
    async fn real_handshakes_verify_trust_name_and_negotiated_protocol() {
        for raw in [
            include_str!("../../profiles/firefox-windows.json"),
            include_str!("../../profiles/chrome-windows.json"),
            include_str!("../../profiles/edge-windows.json"),
        ] {
            assert_eq!(
                negotiate("origin.test", true, UpstreamMode::PreferHttp2, raw)
                    .await
                    .unwrap(),
                b"h2"
            );
            assert_eq!(
                negotiate("origin.test", true, UpstreamMode::Http1Only, raw)
                    .await
                    .unwrap(),
                b"http/1.1"
            );
            assert!(
                negotiate("other.test", true, UpstreamMode::PreferHttp2, raw)
                    .await
                    .is_err()
            );
            assert!(
                negotiate("origin.test", false, UpstreamMode::PreferHttp2, raw)
                    .await
                    .is_err()
            );
        }
    }
}
