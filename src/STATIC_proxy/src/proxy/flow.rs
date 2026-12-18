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

use anyhow::{anyhow, Result};
use crate::behavior::BehavioralNoisePlan;
use bytes::BytesMut;
use http::{HeaderMap, Method, Uri, Version};
use serde_json::Value;
use uuid::Uuid;

/// Flow tracks everything we know about a single HTTP request/response pair as it moves
/// through the STATIC pipeline. Each HTTP/1.1 request or HTTP/2 stream gets its own Flow
/// so stages can mutate headers, bodies, and metadata without touching other traffic.
///
/// A Flow is created immediately after the TLS handshake, populated with the parsed
/// request, run through the stage pipeline, forwarded upstream, and finally logged once
/// the downstream response is delivered. Flows are owned by a single task, so mutating
/// them with `&mut` is safe without extra synchronization.
#[derive(Debug)]
pub struct Flow {
    /// Unique identifier for this request/response pair (UUID v7 = timestamp-sortable).
    /// Used for tracing, logging, and correlating telemetry events.
    pub id: Uuid,

    /// Parsed HTTP request from the client (method, URI, headers, body).
    pub request: RequestParts,

    /// Parsed HTTP response from upstream (status, headers, body).
    /// None until the upstream response arrives (or if the request fails before reaching upstream).
    pub response: Option<ResponseParts>,

    /// Cross-stage metadata scratchpad (TLS SNI, profile selection, CSP nonces, etc.).
    /// Stages write to this to communicate with each other and with telemetry.
    pub metadata: FlowMetadata,
}

impl Flow {
    /// Creates a new Flow for the given request.
    ///
    /// **UUID v7:**
    /// Uuid::now_v7() generates a time-ordered UUID (sortable by creation time), which is
    /// useful for tracing and log correlation. Unlike v4 (random), v7 UUIDs reveal rough
    /// temporal ordering without needing a separate timestamp field.
    pub fn new(request: RequestParts) -> Self {
        Self {
            id: Uuid::now_v7(),
            request,
            response: None,
            metadata: FlowMetadata::default(),
        }
    }
}

/// Parsed HTTP request components (method, URI, version, headers, body).
///
/// **Purpose:**
/// Provides a mutable, owned representation of the client's HTTP request that pipeline
/// stages can inspect and modify. Mirrors hyper's Request type but with owned data for
/// easier mutation across async stage boundaries.
///
/// We keep an owned version of the HTTP request rather than hyper's streaming `Body` so
/// stages can edit data without juggling lifetimes or async readers. Parsing already
/// fills these fields with the real method, URI, headers, and buffered body.
#[derive(Debug, Clone)]
pub struct RequestParts {

    pub method: Method,

    pub uri: Uri,

    pub version: Version,

    pub headers: HeaderMap,

    pub body: BodyBuffer,
}

impl RequestParts {
    // Fetch and XHR negotiate application data, even on a .js URL or when
    // text/html appears as a fallback. Older clients may omit Fetch Metadata.
    pub(crate) fn is_data_request(&self) -> bool {
        if self.method == Method::OPTIONS {
            return true;
        }
        if let Some(dest) = self.headers.get("sec-fetch-dest") {
            return dest.as_bytes().eq_ignore_ascii_case(b"empty");
        }
        if let Some(mode) = self.headers.get("sec-fetch-mode") {
            return !mode.as_bytes().eq_ignore_ascii_case(b"navigate");
        }
        self.headers.contains_key("x-requested-with") || self.has_application_accept()
    }

    pub(crate) fn has_application_accept(&self) -> bool {
        self.headers.get_all(http::header::ACCEPT).iter().any(|value| {
            value.to_str().map_or(true, |raw| raw.split(',').any(|item| {
                let mime = item.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
                mime.contains("/vnd.") || mime.ends_with("+html") || mime.ends_with("+json")
            }))
        })
    }

    pub(crate) fn may_be_document(&self) -> bool {
        !self.is_data_request()
            && self.headers.get("sec-fetch-mode").is_none_or(|mode| {
                mode.as_bytes().eq_ignore_ascii_case(b"navigate")
            })
            && self.headers.get("sec-fetch-dest").is_none_or(|dest| {
                ["document", "iframe", "frame"].iter().any(|kind| {
                    dest.as_bytes().eq_ignore_ascii_case(kind.as_bytes())
                })
            })
    }

    pub(crate) fn is_bootstrap_asset(&self) -> bool {
        if self.method != Method::GET && self.method != Method::HEAD {
            return false;
        }
        if let Some(dest) = self.headers.get("sec-fetch-dest") {
            return ["script", "worker", "sharedworker", "serviceworker"]
                .iter()
                .any(|kind| dest.as_bytes().eq_ignore_ascii_case(kind.as_bytes()));
        }
        let path = self.uri.path().to_ascii_lowercase();
        !self.is_data_request() && (path.ends_with(".js") || path.ends_with(".mjs"))
    }
}

impl Default for RequestParts {
    /// Placeholder request for testing/development before HTTP parsing lands.
    fn default() -> Self {
        Self {
            method: Method::GET,
            uri: Uri::from_static("http://example"),
            version: Version::HTTP_11,
            headers: HeaderMap::new(),
            body: BodyBuffer::default(),
        }
    }
}

/// Parsed HTTP response components (status, version, headers, body).
#[derive(Debug, Default)]
pub struct ResponseParts {

    pub status: http::StatusCode,
    
    pub version: Version,
   
    pub headers: HeaderMap,

    pub body: BodyBuffer,
}

impl ResponseParts {
    pub(crate) fn has_html_type(&self) -> bool {
        self.headers.get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("text/html"))
    }

    // Decide before buffering or decompressing. A partial representation is
    // never a complete document, even if the origin labels it as HTML.
    pub(crate) fn is_html_document_for(&self, request: &RequestParts) -> bool {
        self.status.is_success()
            && self.status != http::StatusCode::PARTIAL_CONTENT
            && !self.headers.contains_key(http::header::CONTENT_RANGE)
            && request.method != Method::HEAD
            && self.has_html_type()
            && request.may_be_document()
    }
}

/// Growable byte buffer for HTTP request/response bodies.
///
/// Bodies are currently fully buffered in memory via `BytesMut`, which keeps stage logic
/// simple (no streaming state machines) at the cost of higher memory usage on very large
/// payloads. We can revisit this once streaming transformations land.
#[derive(Debug, Default, Clone)]
pub struct BodyBuffer {
    /// Internal buffer using BytesMut for efficient growth.
    /// BytesMut pre-allocates capacity and uses copy-on-write for slicing.
    data: BytesMut,
}

impl BodyBuffer {
    /// Appends a byte slice to the buffer. BytesMut handles growth internally so most
    /// appends are a memcpy against pre-allocated capacity.
    pub fn push_bytes(&mut self, chunk: &[u8]) {
        self.data.extend_from_slice(chunk);
    }

    pub fn push_bytes_limited(&mut self, chunk: &[u8], max_len: usize, label: &str) -> Result<()> {
        if chunk.len() > max_len.saturating_sub(self.data.len()) {
            return Err(anyhow!(
                "{label} exceeds configured limit of {max_len} bytes"
            ));
        }

        self.data.extend_from_slice(chunk);
        Ok(())
    }

    /// Returns a read-only view of the buffered data so stages can inspect payloads.
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }

    /// Returns the number of bytes currently buffered.
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Replaces the buffer with new contents.
    pub fn replace(&mut self, chunk: &[u8]) {
        self.data.clear();
        self.data.extend_from_slice(chunk);
    }

    pub fn replace_limited(&mut self, chunk: &[u8], max_len: usize, label: &str) -> Result<()> {
        if chunk.len() > max_len {
            return Err(anyhow!(
                "{label} exceeds configured limit of {max_len} bytes"
            ));
        }

        self.data.clear();
        self.data.extend_from_slice(chunk);
        Ok(())
    }

    /// Returns true when no bytes are buffered.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

/// FlowMetadata is a typed scratchpad for stages to communicate (CSP nonce handoffs,
/// profile selections, protocol labels) and for telemetry to record the final state of
/// the flow without poking at stage internals.
#[derive(Debug, Default)]
pub struct FlowMetadata {
    /// Private transport selection, never serialized to browser configuration.
    pub transport_id: Uuid,

    pub tls_sni: Option<String>,

    pub connect_target: Option<String>,

    pub profile_name: Option<String>,

    pub browser_profile: Option<String>,

    pub user_agent: Option<String>,

    pub fingerprint_config: Value,

    pub js_runtime_config: Value,

    pub csp_nonce: Option<String>,

    pub script_injected: bool,

    pub worker_injected: bool,

    pub worker_coverage: Option<String>,

    pub alt_svc_mutations: Vec<String>,

    pub client_protocol: Option<String>,

    pub request_protocol: Option<String>,

    pub buffering_mode: Option<String>,

    pub websocket_tunnel: bool,

    pub transport_notes: Vec<String>,

    
    pub upstream_protocol: Option<String>,

    pub tls_variant_id: Option<String>,

    pub tls_version: Option<String>,

    pub tls_cipher_suite: Option<String>,

    
    pub behavioral_noise: BehavioralNoiseMetadata,
}

#[derive(Debug, Default)]
pub struct BehavioralNoiseMetadata {
    
    pub enabled: bool,

    pub plan: Option<BehavioralNoisePlan>,

    pub engine_tag: Option<String>,

    pub markers: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::BodyBuffer;

    #[test]
    fn push_bytes_limited_rejects_oversized_append() {
        let mut body = BodyBuffer::default();
        body.push_bytes(b"abcd");

        let err = body
            .push_bytes_limited(b"ef", 5, "request body")
            .expect_err("limit should be enforced");

        assert!(err.to_string().contains("request body exceeds configured limit"));
        assert_eq!(body.as_bytes(), b"abcd");
    }

    #[test]
    fn replace_limited_rejects_oversized_replacement() {
        let mut body = BodyBuffer::default();
        body.push_bytes(b"abcd");

        let err = body
            .replace_limited(b"abcdef", 5, "response body")
            .expect_err("limit should be enforced");

        assert!(err.to_string().contains("response body exceeds configured limit"));
        assert_eq!(body.as_bytes(), b"abcd");
    }
}
