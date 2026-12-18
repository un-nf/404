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

use anyhow::{Context, Result};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use brotli::Decompressor;
use flate2::read::{GzDecoder, ZlibDecoder};
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, TRANSFER_ENCODING};
use http::{HeaderName, HeaderValue};
use std::io::{Cursor, Read};
use zstd::stream::read::Decoder as ZstdDecoder;

use crate::proxy::flow::{Flow, ResponseParts};

use super::csp::{extract_existing_nonce, generate_proxy_nonce, rewrite_policy_for_injected_nonce};
use super::FlowStage;

const INJECTION_MARKER_HEADER: &str = "x-static-injected";
const RUNTIME_ASSET_PATH: &str = "/__static/runtime.js";

// Injection-token scanner, not a DOM serializer. Preserve original bytes and
// skip comments, raw text and inert templates instead of matching substrings.
fn html_tokens(input: &str) -> Vec<(usize, usize, &str, bool)> {
    let bytes = input.as_bytes();
    let mut result = Vec::new();
    let (mut cursor, mut templates, mut foreign) = (0, 0usize, 0usize);
    while cursor < bytes.len() {
        let Some(relative) = input[cursor..].find('<') else {
            break;
        };
        let start = cursor + relative;
        if input[start..].starts_with("<!--") {
            cursor = input[start + 4..]
                .find("-->")
                .map_or(bytes.len(), |end| start + 4 + end + 3);
            continue;
        }
        let closing = bytes.get(start + 1) == Some(&b'/');
        let name_start = start + if closing { 2 } else { 1 };
        let mut end_name = name_start;
        while end_name < bytes.len()
            && (bytes[end_name].is_ascii_alphanumeric()
                || matches!(bytes[end_name], b'!' | b'-' | b':'))
        {
            end_name += 1;
        }
        if end_name == name_start {
            cursor = start + 1;
            continue;
        }
        let name = &input[name_start..end_name];
        if bytes
            .get(end_name)
            .is_some_and(|b| !b.is_ascii_whitespace() && !matches!(b, b'>' | b'/'))
        {
            cursor = end_name;
            continue;
        }
        let mut end = end_name;
        let mut quote = None;
        while end < bytes.len() {
            let b = bytes[end];
            if let Some(q) = quote {
                if b == q {
                    quote = None;
                }
            } else if b == b'\'' || b == b'"' {
                quote = Some(b);
            } else if b == b'>' {
                break;
            }
            end += 1;
        }
        if end == bytes.len() {
            break;
        }
        end += 1;
        cursor = end;
        if name == "template" {
            if closing {
                templates = templates.saturating_sub(1);
            } else {
                templates += 1;
            }
            continue;
        }
        if matches!(name, "svg" | "math") {
            if closing {
                foreign = foreign.saturating_sub(1);
            } else {
                foreign += 1;
            }
        }
        if templates == 0 && (foreign == 0 || name == "script") {
            result.push((start, end, name, closing));
        }
        if !closing
            && matches!(
                name,
                "script"
                    | "style"
                    | "textarea"
                    | "title"
                    | "xmp"
                    | "iframe"
                    | "noembed"
                    | "noframes"
                    | "noscript"
            )
        {
            let close = format!("</{name}");
            cursor = bytes.len();
            let mut scan = end;
            while let Some(at) = input[scan..].find(&close) {
                let position = scan + at;
                let boundary = position + close.len();
                if bytes
                    .get(boundary)
                    .is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b'>' | b'/'))
                {
                    cursor = position;
                    break;
                }
                scan = boundary;
            }
        }
        if name == "plaintext" && !closing {
            break;
        }
    }
    result
}

#[derive(Clone)]
pub struct JsInjectionStage {
    debug: bool,
    max_decompressed_html_bytes: usize,
}

impl JsInjectionStage {
    pub fn new(debug: bool, max_decompressed_html_bytes: usize) -> Self {
        Self {
            debug,
            max_decompressed_html_bytes,
        }
    }

    fn inject_worker(&self, flow: &mut Flow) -> Result<bool> {
        let destination = flow
            .request
            .headers
            .get("sec-fetch-dest")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(
            destination.as_str(),
            "worker" | "sharedworker" | "serviceworker"
        ) {
            return Ok(false);
        }
        if flow.metadata.worker_injected {
            return Ok(true);
        }
        flow.metadata.worker_coverage = Some("unavailable: response prerequisites".into());
        let mode = flow
            .request
            .headers
            .get("sec-fetch-mode")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !matches!(mode, "cors" | "same-origin") {
            return Ok(true);
        }
        let fingerprint = flow
            .metadata
            .js_runtime_config
            .get("fingerprint")
            .unwrap_or(&flow.metadata.js_runtime_config);
        if !fingerprint.get("user_agent").is_some_and(|v| v.is_string()) {
            return Ok(true);
        }
        crate::runtime_schema::validate_fingerprint(fingerprint)?;
        let profile_json = serde_json::to_string(&worker_profile(fingerprint))?;
        let Some(response) = flow.response.as_mut() else {
            return Ok(true);
        };
        if response.status != http::StatusCode::OK {
            return Ok(true);
        }
        let mime = response
            .headers
            .get(CONTENT_TYPE)
            .and_then(|x| x.to_str().ok())
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !matches!(
            mime.as_str(),
            "text/javascript"
                | "application/javascript"
                | "application/ecmascript"
                | "text/ecmascript"
        ) {
            return Ok(true);
        }
        if !self.ensure_plain_body(response)? {
            return Ok(true);
        }
        let Ok(source) = std::str::from_utf8(response.body.as_bytes()) else {
            return Ok(true);
        };
        if source.len() > 2 * 1024 * 1024 {
            flow.metadata.worker_coverage = Some("unsupported: worker parser size budget".into());
            return Ok(true);
        }
        let Some((index, syntax_module)) = worker_prelude(source) else {
            flow.metadata.worker_coverage =
                Some("unsupported: source syntax not supported by parser".into());
            return Ok(true);
        };
        // Fetch mode, not the presence of import/export tokens, identifies a
        // browser's module worker fetch. A token-free module still forbids
        // importScripts and must receive the module bootstrap.
        let module = mode == "cors" || syntax_module;
        if module && !permits_worker_bootstrap_import(&response.headers) {
            flow.metadata.worker_coverage =
                Some("unsupported: worker CSP disallows bootstrap import".into());
            return Ok(true);
        }
        let bootstrap = if module {
            let encoded =
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(profile_json.as_bytes());
            let url = format!("/__static/worker-module.js?profile={encoded}");
            format!("import {};\n", serde_json::to_string(&url)?)
        } else {
            format!(
                ";{}({});\n",
                crate::assets::ScriptBundle::load().worker_classic,
                profile_json
            )
        };
        let mut rewritten = String::with_capacity(source.len() + bootstrap.len());
        rewritten.push_str(&source[..index]);
        rewritten.push_str("\n");
        rewritten.push_str(&bootstrap);
        rewritten.push_str(&source[index..]);
        response.body.replace_limited(
            rewritten.as_bytes(),
            self.max_decompressed_html_bytes,
            "rewritten worker body",
        )?;
        for key in [
            "etag",
            "last-modified",
            "content-md5",
            "digest",
            "content-digest",
            "repr-digest",
        ] {
            response.headers.remove(key);
        }
        response.headers.insert(
            CONTENT_LENGTH,
            HeaderValue::from_str(&response.body.len().to_string())?,
        );
        Self::prevent_session_reuse(response);
        flow.metadata.worker_injected = true;
        flow.metadata.worker_coverage = Some(format!(
            "{destination}: selected surfaces bootstrap inserted; execution unverified"
        ));
        Ok(true)
    }

    fn should_inject(&self, flow: &mut Flow) -> Result<bool> {
        if flow.metadata.script_injected {
            return Ok(false);
        }

        let response = match flow.response.as_mut() {
            Some(resp) => resp,
            None => return Ok(false),
        };

        if !response.is_html_document_for(&flow.request) {
            return Ok(false);
        }

        if !self.ensure_plain_body(response)? {
            return Ok(false);
        }

        if response.body.is_empty() {
            return Ok(false);
        }

        if std::str::from_utf8(response.body.as_bytes()).is_err() {
            return Ok(false);
        }

        Ok(true)
    }

    fn render_runtime_config(&self, flow: &Flow) -> String {
        serde_json::to_string(&flow.metadata.js_runtime_config)
            .unwrap_or_else(|_| "{}".to_string())
            .replace("</script>", "<\\/script>")
    }

    fn encode_runtime_config(&self, flow: &Flow) -> String {
        BASE64_STANDARD.encode(self.render_runtime_config(flow))
    }

    fn build_injection_block(&self, flow: &Flow) -> String {
        let config_b64 = self.encode_runtime_config(flow);

        let nonce_attr = flow
            .metadata
            .csp_nonce
            .as_deref()
            .map(|nonce| format!(" nonce=\"{}\"", nonce))
            .unwrap_or_default();

        let mut block = String::with_capacity(config_b64.len() + 160);
        block.push_str("<script src=\"");
        block.push_str(RUNTIME_ASSET_PATH);
        block.push_str("\" data-static-config-b64=\"");
        block.push_str(&config_b64);
        block.push_str("\"");
        block.push_str(&nonce_attr);
        block.push_str("></script>\n");

        block
    }

    fn ensure_plain_body(&self, response: &mut ResponseParts) -> Result<bool> {
        let Some(raw) = response.headers.get(CONTENT_ENCODING) else {
            return Ok(true);
        };
        let encodings: Vec<String> = raw
            .to_str()
            .unwrap_or_default()
            .split(',')
            .map(|token| token.trim().to_ascii_lowercase())
            .filter(|token| !token.is_empty() && token != "identity")
            .collect();

        if encodings.is_empty() {
            response.headers.remove(CONTENT_ENCODING);
            return Ok(true);
        }

        let mut decoded = response.body.as_bytes().to_vec();
        for encoding in encodings.into_iter().rev() {
            decoded = match encoding.as_str() {
                "gzip" | "x-gzip" => self.decode_gzip(&decoded)?,
                "deflate" => self.decode_deflate(&decoded)?,
                "br" => self.decode_brotli(&decoded)?,
                "zstd" | "zst" => self.decode_zstd(&decoded)?,
                other => {
                    tracing::debug!(encoding = %other, "js_injector: unsupported content-encoding");
                    return Ok(false);
                }
            };
        }

        response.body.replace_limited(
            &decoded,
            self.max_decompressed_html_bytes,
            "decompressed HTML response body",
        )?;
        response.headers.remove(CONTENT_ENCODING);
        response.headers.remove(TRANSFER_ENCODING);
        let len_value = HeaderValue::from_str(&response.body.len().to_string())
            .context("invalid content-length after body decode")?;
        response.headers.insert(CONTENT_LENGTH, len_value);
        Ok(true)
    }

    fn decode_gzip(&self, data: &[u8]) -> Result<Vec<u8>> {
        let mut decoder = GzDecoder::new(data);
        self.read_decompressed_limited(&mut decoder)
    }

    fn decode_deflate(&self, data: &[u8]) -> Result<Vec<u8>> {
        let mut decoder = ZlibDecoder::new(data);
        self.read_decompressed_limited(&mut decoder)
    }

    fn decode_brotli(&self, data: &[u8]) -> Result<Vec<u8>> {
        let cursor = Cursor::new(data);
        let mut decoder = Decompressor::new(cursor, 4096);
        self.read_decompressed_limited(&mut decoder)
    }

    fn decode_zstd(&self, data: &[u8]) -> Result<Vec<u8>> {
        let mut decoder =
            ZstdDecoder::new(Cursor::new(data)).context("failed to decode zstd body")?;
        self.read_decompressed_limited(&mut decoder)
    }

    fn read_decompressed_limited<R: Read>(&self, reader: &mut R) -> Result<Vec<u8>> {
        let mut decoded = Vec::new();
        let mut chunk = [0u8; 8192];

        loop {
            let read = reader.read(&mut chunk)?;
            if read == 0 {
                break;
            }

            if read
                > self
                    .max_decompressed_html_bytes
                    .saturating_sub(decoded.len())
            {
                anyhow::bail!(
                    "decompressed HTML response body exceeds configured limit of {} bytes",
                    self.max_decompressed_html_bytes
                );
            }

            decoded.extend_from_slice(&chunk[..read]);
        }

        Ok(decoded)
    }

    fn prevent_session_reuse(response: &mut ResponseParts) {
        response.headers.insert(http::header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
        for key in ["etag", "last-modified", "expires", "content-md5", "digest", "content-digest", "repr-digest"] {
            response.headers.remove(key);
        }
    }

    fn mark_injected_response(response: &mut ResponseParts) {
        Self::prevent_session_reuse(response);
        response.headers.insert(
            HeaderName::from_static(INJECTION_MARKER_HEADER),
            HeaderValue::from_static("1"),
        );
    }

    fn choose_insertion_strategy(&self, body_lower: &str) -> InsertionStrategy {
        let first_script = html_tokens(body_lower)
            .into_iter()
            .find(|(_, _, name, closing)| *name == "script" && !closing)
            .map(|(start, _, _, _)| start)
            .unwrap_or(usize::MAX);
        if let Some(idx) = Self::find_tag_end(body_lower, "<head") {
            if idx <= first_script {
                return InsertionStrategy::InsideHead(idx);
            }
        }
        if let Some(idx) = Self::find_tag_end(body_lower, "<html") {
            if idx <= first_script {
                return InsertionStrategy::CreateHeadAt(idx);
            }
        }
        if let Some(idx) = Self::find_doctype_end(body_lower) {
            if idx <= first_script {
                return InsertionStrategy::CreateHeadAt(idx);
            }
        }
        InsertionStrategy::PrependHead
    }

    fn find_tag_end(body_lower: &str, tag: &str) -> Option<usize> {
        html_tokens(body_lower)
            .into_iter()
            .find(|(_, _, name, closing)| !closing && *name == tag.trim_start_matches('<'))
            .map(|(_, end, _, _)| end)
    }

    fn find_doctype_end(body_lower: &str) -> Option<usize> {
        Self::find_tag_end(body_lower, "<!doctype")
    }

    fn prepare_document_policy(flow: &mut Flow, body: &str) {
        let meta = inspect_meta_csp(body);
        if flow.metadata.csp_nonce.is_none() && meta.present {
            flow.metadata.csp_nonce = Some(meta.nonce.unwrap_or_else(generate_proxy_nonce));
        }

        // The parent runtime uses child.Function(string). A blocked attempt
        // still emits a policy violation even if JavaScript catches the error.
        let restricted = meta.blocks_frame_constructor || flow.response.as_ref().is_some_and(|response| {
            response.headers.get_all("content-security-policy").iter().any(|value| {
                value.to_str().is_ok_and(blocks_frame_constructor)
            })
        });
        if restricted {
            let config = &mut flow.metadata.js_runtime_config;
            let fingerprint = match config.get_mut("fingerprint") {
                Some(nested) => nested,
                None => config,
            };
            if let Some(fields) = fingerprint.as_object_mut() {
                fields.insert("enable_iframe_protection".into(), false.into());
            }
        }
    }

    fn rewrite_meta_csp(body: &str, nonce: &str) -> String {
        rewrite_meta_csp_tags(body, nonce)
    }
}

#[derive(Clone, Debug)]
struct HtmlAttrMatch {
    full_range: std::ops::Range<usize>,
    value: String,
    quote: Option<char>,
}

#[derive(Default)]
struct MetaCsp {
    present: bool,
    nonce: Option<String>,
    blocks_frame_constructor: bool,
}

// Function(string) is controlled by script-src, falling back to default-src.
// Each enforced policy must allow it. Only the first occurrence of a directive
// counts. script-src-elem, inline nonces and Wasm permissions do not grant eval.
fn blocks_frame_constructor(value: &str) -> bool {
    value.split(',').any(|policy| {
        let mut script = None;
        let mut default = None;
        for directive in policy.split(';') {
            let mut tokens = directive.split_ascii_whitespace();
            let Some(name) = tokens.next() else { continue };
            if name.eq_ignore_ascii_case("require-trusted-types-for") {
                return true;
            }
            let target = if name.eq_ignore_ascii_case("script-src") {
                &mut script
            } else if name.eq_ignore_ascii_case("default-src") {
                &mut default
            } else {
                continue;
            };
            target.get_or_insert_with(|| {
                tokens.any(|token| token.eq_ignore_ascii_case("'unsafe-eval'"))
            });
        }
        !script.or(default).unwrap_or(true)
    })
}

// find_html_attr returns source bytes, not the HTML parser's decoded value.
// A reference such as &#39; contains a semicolon that is not a CSP separator.
// Preserve the entire attribute if it might need HTML decoding. Never use a
// partially parsed policy for nonce discovery or re-escape its ampersands.
fn plain_meta_policy(tag: &str) -> Option<HtmlAttrMatch> {
    find_html_attr(tag, "content").filter(|attr| !attr.value.contains('&'))
}

fn inspect_meta_csp(body: &str) -> MetaCsp {
    let mut meta = MetaCsp::default();
    for (start, end) in find_meta_csp_tag_ranges(body) {
        let tag = &body[start..end];
        if !is_csp_meta_tag(tag) {
            continue;
        }
        meta.present = true;
        if let Some(content) = find_html_attr(tag, "content") {
            meta.blocks_frame_constructor |= blocks_frame_constructor(&content.value);
            if meta.nonce.is_none() && !content.value.contains('&') {
                meta.nonce = extract_existing_nonce(&content.value);
            }
        }
    }
    meta
}

fn rewrite_meta_csp_tags(body: &str, nonce: &str) -> String {
    let tag_ranges = find_meta_csp_tag_ranges(body);
    if tag_ranges.is_empty() {
        return body.to_string();
    }

    let mut rewritten = String::with_capacity(body.len() + 128);
    let mut cursor = 0;

    for (start, end) in tag_ranges {
        rewritten.push_str(&body[cursor..start]);
        let tag = &body[start..end];
        rewritten.push_str(&rewrite_meta_csp_tag(tag, nonce));
        cursor = end;
    }

    rewritten.push_str(&body[cursor..]);
    rewritten
}

fn rewrite_meta_csp_tag(tag: &str, nonce: &str) -> String {
    if !is_csp_meta_tag(tag) {
        return tag.to_string();
    }

    let Some(content_attr) = plain_meta_policy(tag) else {
        return tag.to_string();
    };

    let rewritten_policy = rewrite_policy_for_injected_nonce(&content_attr.value, nonce);
    if rewritten_policy == content_attr.value {
        return tag.to_string();
    }
    let replacement = match content_attr.quote {
        Some('\'') => format!(
            "content='{}'",
            escape_single_quoted_html_attr(&rewritten_policy)
        ),
        _ => format!(
            "content=\"{}\"",
            escape_double_quoted_html_attr(&rewritten_policy)
        ),
    };

    let mut rewritten = String::with_capacity(tag.len() + replacement.len());
    rewritten.push_str(&tag[..content_attr.full_range.start]);
    rewritten.push_str(&replacement);
    rewritten.push_str(&tag[content_attr.full_range.end..]);
    rewritten
}

fn find_meta_csp_tag_ranges(body: &str) -> Vec<(usize, usize)> {
    let body_lower = body.to_ascii_lowercase();
    html_tokens(&body_lower)
        .into_iter()
        .filter(|(_, _, name, closing)| *name == "meta" && !closing)
        .map(|(start, end, _, _)| (start, end))
        .collect()
}

fn is_csp_meta_tag(tag: &str) -> bool {
    find_html_attr(tag, "http-equiv")
        .map(|attr| attr.value.eq_ignore_ascii_case("content-security-policy"))
        .unwrap_or(false)
}

fn find_html_attr(tag: &str, target_name: &str) -> Option<HtmlAttrMatch> {
    let bytes = tag.as_bytes();
    let mut idx = 0;

    while idx < bytes.len() && bytes[idx] != b'<' {
        idx += 1;
    }
    if idx < bytes.len() {
        idx += 1;
    }
    while idx < bytes.len() && !bytes[idx].is_ascii_whitespace() && bytes[idx] != b'>' {
        idx += 1;
    }

    while idx < bytes.len() {
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() || bytes[idx] == b'>' || bytes[idx] == b'/' {
            break;
        }

        let name_start = idx;
        while idx < bytes.len()
            && !bytes[idx].is_ascii_whitespace()
            && bytes[idx] != b'='
            && bytes[idx] != b'>'
        {
            idx += 1;
        }
        let name_end = idx;

        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }

        let mut value = String::new();
        let mut quote = None;
        if idx < bytes.len() && bytes[idx] == b'=' {
            idx += 1;
            while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            if idx < bytes.len() && (bytes[idx] == b'"' || bytes[idx] == b'\'') {
                quote = Some(bytes[idx] as char);
                let quoted = bytes[idx];
                idx += 1;
                let value_start = idx;
                while idx < bytes.len() && bytes[idx] != quoted {
                    idx += 1;
                }
                value = tag[value_start..idx].to_string();
                if idx < bytes.len() {
                    idx += 1;
                }
            } else {
                let value_start = idx;
                while idx < bytes.len() && !bytes[idx].is_ascii_whitespace() && bytes[idx] != b'>' {
                    idx += 1;
                }
                value = tag[value_start..idx].to_string();
            }
        }

        let name = &tag[name_start..name_end];
        if name.eq_ignore_ascii_case(target_name) {
            return Some(HtmlAttrMatch {
                full_range: name_start..idx,
                value,
                quote,
            });
        }
    }

    None
}

fn escape_double_quoted_html_attr(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
}

fn escape_single_quoted_html_attr(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('\'', "&#39;")
        .replace('<', "&lt;")
}

#[derive(Debug, PartialEq)]
enum InsertionStrategy {
    InsideHead(usize),
    CreateHeadAt(usize),
    PrependHead,
}

fn permits_worker_bootstrap_import(headers: &http::HeaderMap) -> bool {
    headers
        .get_all(http::header::CONTENT_SECURITY_POLICY)
        .iter()
        .all(|policy| {
            let Ok(policy) = policy.to_str() else {
                return false;
            };
            let mut script = None;
            let mut default = None;
            for directive in policy.split(';') {
                let mut parts = directive.split_whitespace();
                match parts.next().unwrap_or("").to_ascii_lowercase().as_str() {
                    "script-src" if script.is_none() => script = Some(parts.collect::<Vec<_>>()),
                    "default-src" if default.is_none() => default = Some(parts.collect::<Vec<_>>()),
                    _ => {}
                }
            }
            let Some(tokens) = script.or(default) else {
                return true;
            };
            !tokens.contains(&"'strict-dynamic'")
                && tokens
                    .iter()
                    .any(|token| *token == "'self'" || *token == "*")
        })
}

fn worker_profile(fingerprint: &serde_json::Value) -> serde_json::Value {
    let mut profile = serde_json::Map::new();
    for key in [
        "rendering_input",
        "enable_navigator_spoof",
        "user_agent",
        "app_version",
        "platform",
        "vendor",
        "vendorSub",
        "productSub",
        "browser_family",
        "browser_variant",
        "profile_variant",
        "browser_type",
        "browser_version",
        "oscpu",
        "buildID",
        "hardware_concurrency",
        "device_memory",
        "max_touch_points",
        "languages",
        "language",
        "do_not_track",
        "pdf_viewer_enabled",
        "ua_data",
        "sec_ch_ua_platform",
        "enable_network_spoof",
        "downlink",
        "rtt",
        "effective_type",
        "connection_type",
        "timezone",
        "timezone_legacy_policy",
        "enable_timezone_spoof",
        "enable_performance_spoof",
        "enable_webgl_spoof",
        "webgl_policy",
        "webgl_vendor",
        "webgl_renderer",
        "webgl_contexts",
        "storage_quota",
        "storage_usage",
        "enable_storage_spoof",
        "permission_states",
        "enable_geolocation_spoof",
        "media_capabilities",
        "cookie_enabled",
        "save_data",
        "enable_permissions_spoof",
        "enable_notifications_spoof",
        "enable_battery_spoof",
        "enable_media_capabilities_spoof",
        "enable_canvas_spoof",
        "enable_fingerprint_drift",
        "canvas_noise",
        "canvas_export_budget",
        "canvas_readback_mode",
        "canvas_redaction_color",
    ] {
        if let Some(value) = fingerprint.get(key) {
            profile.insert(key.into(), value.clone());
        }
    }
    serde_json::Value::Object(profile)
}

fn worker_prelude(source: &str) -> Option<(usize, bool)> {
    let allocator = oxc_allocator::Allocator::default();
    let parsed =
        oxc_parser::Parser::new(&allocator, source, oxc_span::SourceType::unambiguous()).parse();
    if !parsed.errors.is_empty() || parsed.panicked {
        return None;
    }
    let program = parsed.program;
    let module = program.source_type.is_module();
    let index = program
        .directives
        .last()
        .map(|directive| directive.span.end as usize)
        .or_else(|| {
            program
                .hashbang
                .as_ref()
                .map(|hashbang| hashbang.span.end as usize)
        })
        .unwrap_or(if source.starts_with('\u{feff}') { 3 } else { 0 });
    // The separator protects a hashbang or an ASI-terminated directive.
    Some((index, module))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::flow::RequestParts;
    use brotli::CompressorWriter;
    use flate2::{
        write::{GzEncoder, ZlibEncoder},
        Compression,
    };
    use serde_json::json;
    use std::io::Write;
    use zstd::stream::encode_all as zstd_encode_all;

    #[test]
    fn architecture_tokens_ignore_inert_and_raw_text_decoys() {
        let input="<!-- <head><script> --> <template><script>x</script></template><style>/* </stylefake><script> */</style><head data-x='>'><script>real</script>";
        let tokens = html_tokens(input);
        let scripts: Vec<_> = tokens
            .iter()
            .filter(|(_, _, name, closing)| *name == "script" && !closing)
            .collect();
        assert_eq!(scripts.len(), 1);
        assert!(input[scripts[0].0..].starts_with("<script>real"));
        assert_eq!(
            JsInjectionStage::new(false, 1048576)
                .choose_insertion_strategy("<svg><head><script>x</script></head></svg>"),
            InsertionStrategy::PrependHead
        );
    }

    fn worker_flow(destination: &str, mode: &str, source: &str) -> Flow {
        let mut request = RequestParts::default();
        request.uri = "https://fixture.test/worker.js".parse().unwrap();
        request.headers.insert(
            "sec-fetch-dest",
            HeaderValue::from_str(destination).unwrap(),
        );
        request
            .headers
            .insert("sec-fetch-mode", HeaderValue::from_str(mode).unwrap());
        let mut flow = Flow::new(request);
        let profile_source = match std::env::var("STATIC_BROWSER_PROFILE").as_deref() {
            Ok("firefox") => include_str!("../../../profiles/firefox-windows.json"),
            Ok("edge") => include_str!("../../../profiles/edge-windows.json"),
            _ => include_str!("../../../profiles/chrome-windows.json"),
        };
        let mut profile: serde_json::Value = serde_json::from_str(profile_source).unwrap();
        profile["fingerprint"]["rendering_input"] =
            serde_json::Value::String("worker-runtime-test-seed".to_string());
        flow.metadata.js_runtime_config = json!({ "fingerprint": profile["fingerprint"], "startup_salt": "must-not-be-published" });
        let mut response = ResponseParts::default();
        response
            .headers
            .insert(CONTENT_TYPE, HeaderValue::from_static("text/javascript"));
        response.body.replace(source.as_bytes());
        flow.response = Some(response);
        flow
    }

    #[tokio::test]
    async fn workers_preserve_directives_and_deduplicate_trusted_flow() {
        for destination in ["worker", "sharedworker", "serviceworker"] {
            let mut flow = worker_flow(
                destination,
                "same-origin",
                "/* leading */ 'use strict';\npostMessage(location.href);",
            );
            let stage = JsInjectionStage::new(false, 16 * 1024 * 1024);
            stage.on_response_body(&mut flow).await.unwrap();
            let first = flow.response.as_ref().unwrap().body.as_bytes().to_vec();
            let source = std::str::from_utf8(&first).unwrap();
            assert!(source.starts_with("/* leading */ 'use strict';"));
            assert!(!source.contains("must-not-be-published"));
            assert!(source.contains("worker-runtime-test-seed"));
            assert!(flow.metadata.worker_injected);
            assert!(!flow.metadata.script_injected);
            stage.on_response_body(&mut flow).await.unwrap();
            assert_eq!(
                flow.response.as_ref().unwrap().body.as_bytes(),
                first.as_slice()
            );
        }
    }

    #[tokio::test]
    async fn module_worker_bootstrap_import_precedes_application_imports() {
        let mut flow = worker_flow(
            "worker",
            "same-origin",
            "import './dependency.js';\npostMessage(navigator.userAgent);",
        );
        JsInjectionStage::new(false, 16 * 1024 * 1024)
            .on_response_body(&mut flow)
            .await
            .unwrap();
        let source = std::str::from_utf8(flow.response.as_ref().unwrap().body.as_bytes()).unwrap();
        assert!(source.starts_with("\nimport \"/__static/worker-module.js?profile="));
        assert!(source.ends_with("import './dependency.js';\npostMessage(navigator.userAgent);"));
    }

    #[test]
    fn worker_parser_preserves_directives_and_distinguishes_module_syntax() {
        let source = "#!worker\n'use strict'; doWork()";
        let (index, module) = worker_prelude(source).unwrap();
        assert!(source[..index].contains("'use strict'"));
        assert!(!module);
        assert!(worker_prelude("'use strict'\ndoWork()").is_some());
        assert!(worker_prelude("import './dependency.js';").unwrap().1);
        assert!(
            !worker_prelude("const text = 'import ./dependency.js';")
                .unwrap()
                .1
        );
        assert!(worker_prelude("/* unterminated").is_none());
        assert!(worker_prelude("'unterminated").is_none());
    }

    #[tokio::test]
    async fn worker_skip_cases_report_unavailable_without_changing_source() {
        for (mode, mime) in [
            ("no-cors", "text/javascript"),
            ("same-origin", "text/plain"),
        ] {
            let mut flow = worker_flow("worker", mode, "postMessage('native')");
            flow.response
                .as_mut()
                .unwrap()
                .headers
                .insert(CONTENT_TYPE, HeaderValue::from_str(mime).unwrap());
            JsInjectionStage::new(false, 16 * 1024 * 1024)
                .on_response_body(&mut flow)
                .await
                .unwrap();
            assert!(!flow.metadata.worker_injected);
            assert_eq!(
                flow.response.as_ref().unwrap().body.as_bytes(),
                b"postMessage('native')"
            );
            assert!(flow.metadata.worker_coverage.is_some());
        }
    }
    #[tokio::test]
    async fn architecture_token_free_module_worker_uses_fetch_mode() {
        let mut flow = worker_flow("worker", "cors", "postMessage(typeof importScripts)");
        JsInjectionStage::new(false, 16 * 1024 * 1024)
            .on_response_body(&mut flow)
            .await
            .unwrap();
        let source = std::str::from_utf8(flow.response.as_ref().unwrap().body.as_bytes()).unwrap();
        assert!(
            source.contains("import "),
            "module bootstrap must not depend on app import/export syntax"
        );
        assert!(flow.metadata.worker_injected);
    }

    #[tokio::test]
    async fn module_worker_csp_is_not_weakened_or_given_a_forbidden_import() {
        let mut flow = worker_flow("worker", "same-origin", "import './dependency.js';");
        flow.response.as_mut().unwrap().headers.insert(
            http::header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("script-src https://cdn.example; worker-src 'none'"),
        );
        JsInjectionStage::new(false, 16 * 1024 * 1024)
            .on_response_body(&mut flow)
            .await
            .unwrap();
        assert!(!flow.metadata.worker_injected);
        assert_eq!(
            flow.response.as_ref().unwrap().body.as_bytes(),
            b"import './dependency.js';"
        );
        assert!(flow
            .metadata
            .worker_coverage
            .as_deref()
            .unwrap()
            .contains("CSP"));
    }

    #[tokio::test]
    async fn export_worker_browser_fixtures() {
        let Some(directory) = std::env::var_os("STATIC_BROWSER_FIXTURE_DIR") else {
            return;
        };
        let directory = std::path::PathBuf::from(directory);
        std::fs::create_dir_all(&directory).unwrap();
        let fixtures = [
            ("classic.js", "worker", "same-origin", "'use strict';\nimportScripts('./helper.js'); readPrivacy().then(privacy=>postMessage({ua:navigator.userAgent, helper, href:location.href, privacy, strict:(function(){return this===undefined})()}));"),
            ("module.js", "worker", "cors", "import {snapshot} from './dependency.js'; readPrivacy().then(privacy=>postMessage({ua:navigator.userAgent, dependency:snapshot, href:import.meta.url, privacy}));"),
            ("shared.js", "sharedworker", "same-origin", "let count=0; onconnect=async e=>e.ports[0].postMessage({ua:navigator.userAgent,count:++count,href:location.href,privacy:await readPrivacy()});"),
            ("service.js", "serviceworker", "same-origin", "const initial=navigator.userAgent; onmessage=async e=>e.ports[0].postMessage({ua:initial,href:location.href,privacy:await readPrivacy()});"),
            ("service-module.js", "serviceworker", "cors", "import {snapshot} from './dependency.js'; onmessage=async e=>e.ports[0].postMessage({ua:navigator.userAgent,dependency:snapshot,href:import.meta.url,privacy:await readPrivacy()});"),
        ];
        for (name, destination, mode, source) in fixtures {
            let privacy_probe = r#"
              async function readPrivacy() {
                const result = {};
                if(navigator.storage) result.storage = await navigator.storage.estimate();
                if(typeof Notification === 'function') result.notification = Notification.permission;
                if(navigator.permissions) {
                  try {result.permission = (await navigator.permissions.query({name:'notifications'})).state}
                  catch(e) {result.permissionUnavailable = e.name}
                }
                if(navigator.mediaCapabilities) result.media = await navigator.mediaCapabilities.decodingInfo({
                  type:'file',audio:{contentType:'audio/webm; codecs="opus"',channels:'2',bitrate:128000,samplerate:48000}});
                if(typeof OffscreenCanvas === 'function') {
                  const canvas=new OffscreenCanvas(32,32),context=canvas.getContext('2d');
                  context.fillStyle='#4080c0';context.fillRect(0,0,32,32);
                  const first=context.getImageData(0,0,32,32),second=context.getImageData(0,0,32,32);
                  result.canvas={changed:Array.from(first.data).some((value,index)=>value!==[64,128,192,255][index%4]),
                    repeated:Array.from(first.data).every((value,index)=>value===second.data[index]),blob:(await canvas.convertToBlob()).size};
                }
                return result;
              }
            "#;
            let source = format!("{source}\n{privacy_probe}");
            let mut flow = worker_flow(destination, mode, &source);
            JsInjectionStage::new(false, 16 * 1024 * 1024)
                .on_response_body(&mut flow)
                .await
                .unwrap();
            assert!(flow.metadata.worker_injected);
            std::fs::write(
                directory.join(name),
                flow.response.as_ref().unwrap().body.as_bytes(),
            )
            .unwrap();
        }
        std::fs::write(
            directory.join("worker-module.bundle.js"),
            crate::assets::ScriptBundle::load().worker_module.as_bytes(),
        )
        .unwrap();
        std::fs::write(
            directory.join("runtime.bundle.js"),
            crate::assets::ScriptBundle::load().runtime.as_bytes(),
        )
        .unwrap();
    }

    #[test]
    fn worker_profile_carries_privacy_observations_without_private_material() {
        let fingerprint = json!({"storage_quota": 107374182400u64,
            "storage_usage": 1048576, "enable_storage_spoof": false,
            "permission_states": {"camera":"denied"}, "media_capabilities":{"smooth":true},
            "enable_navigator_spoof":false, "rendering_input":"origin-only", "canvas_hash":"legacy", "startup_salt":"private-salt", "nonce":"private-nonce"});
        let profile = worker_profile(&fingerprint);
        for key in [
            "storage_quota",
            "storage_usage",
            "enable_storage_spoof",
            "permission_states",
            "media_capabilities",
        ] {
            assert_eq!(profile[key], fingerprint[key]);
        }
        assert_eq!(profile["enable_navigator_spoof"], false);
        assert_eq!(profile["rendering_input"], "origin-only");
        for key in ["startup_salt", "nonce"] {
            assert!(profile.get(key).is_none());
        }
    }

    fn gzip_encode(data: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn deflate_encode(data: &[u8]) -> Vec<u8> {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn brotli_encode(data: &[u8]) -> Vec<u8> {
        let mut encoded = Vec::new();
        {
            let mut encoder = CompressorWriter::new(&mut encoded, 4096, 5, 22);
            encoder.write_all(data).unwrap();
        }
        encoded
    }

    #[test]
    fn render_runtime_config_escapes_script_terminator() {
        let stage = JsInjectionStage::new(false, 16 * 1024 * 1024);
        let mut flow = Flow::new(RequestParts::default());
        flow.metadata.js_runtime_config = json!({
            "value": "before </script> after",
        });

        let rendered = stage.render_runtime_config(&flow);

        assert!(rendered.contains("before <\\/script> after"));
        assert!(!rendered.contains("</script>"));
    }

    #[test]
    fn build_injection_block_emits_config_and_runtime() {
        let stage = JsInjectionStage::new(false, 16 * 1024 * 1024);
        let mut flow = Flow::new(RequestParts::default());
        flow.metadata.csp_nonce = Some("nonce-123".to_string());
        flow.metadata.js_runtime_config = json!({
            "fingerprint": {
                "platform": "Windows",
            },
        });

        let block = stage.build_injection_block(&flow);

        assert!(block.contains("<script src=\"/__static/runtime.js\""));
        assert!(block.contains("data-static-config-b64=\""));
        assert!(block.contains(" nonce=\"nonce-123\""));
    }

    #[tokio::test]
    async fn origin_markers_do_not_suppress_injection_and_flow_injects_once() {
        let stage = JsInjectionStage::new(false, 16 * 1024 * 1024);
        for marker in [
            "__404_bootstrap_version",
            "__STATIC_RUNTIME__",
            "__static_profile",
        ] {
            let mut flow = Flow::new(RequestParts::default());
            let mut response = ResponseParts::default();
            response
                .headers
                .insert(CONTENT_TYPE, HeaderValue::from_static("text/html"));
            response
                .body
                .replace(format!("<html><head></head><body>{marker}</body></html>").as_bytes());
            flow.response = Some(response);

            stage.on_response_body(&mut flow).await.unwrap();
            assert!(flow.metadata.script_injected);
            let first = flow.response.as_ref().unwrap().body.as_bytes().to_vec();
            assert!(std::str::from_utf8(&first)
                .unwrap()
                .contains("data-static-config-b64"));

            stage.on_response_body(&mut flow).await.unwrap();
            assert_eq!(
                flow.response.as_ref().unwrap().body.as_bytes(),
                first.as_slice()
            );
        }
    }

    #[tokio::test]
    async fn html_fetch_cache_cannot_supply_a_later_navigation() {
        let mut flow = Flow::new(RequestParts::default());
        flow.request.headers.insert("sec-fetch-dest", HeaderValue::from_static("empty"));
        let mut response = ResponseParts::default();
        response.headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/html"));
        response.headers.insert("vary", HeaderValue::from_static("Origin"));
        flow.response = Some(response);
        let stage = JsInjectionStage::new(false, 1024);
        stage.on_response_headers(&mut flow).await.unwrap();
        let headers = &flow.response.as_ref().unwrap().headers;
        let values: Vec<_> = headers.get_all("vary").iter().map(|v| v.to_str().unwrap()).collect();
        assert_eq!(values, ["Origin", "Sec-Fetch-Dest, Sec-Fetch-Mode, Accept, X-Requested-With"]);
        assert!(!headers.contains_key("access-control-allow-origin"));
    }

    #[tokio::test]
    async fn data_responses_remain_byte_exact_before_decoding_or_injection() {
        for (dest, mode, mime, status) in [
            ("empty", "cors", "text/html", 200),
            ("empty", "same-origin", "text/html", 200),
            ("font", "cors", "text/html", 200),
            ("document", "navigate", "text/plain; note=text/html", 200),
            ("document", "navigate", "text/html", 206),
        ] {
            let mut flow = Flow::new(RequestParts::default());
            flow.request.headers.insert("sec-fetch-dest", HeaderValue::from_static(dest));
            flow.request.headers.insert("sec-fetch-mode", HeaderValue::from_static(mode));
            let mut response = ResponseParts::default();
            response.status = http::StatusCode::from_u16(status).unwrap();
            response.headers.insert(CONTENT_TYPE, HeaderValue::from_static(mime));
            response.headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
            response.headers.insert("etag", HeaderValue::from_static("v1"));
            let headers = response.headers.clone();
            let data = gzip_encode(b"<section>partial</section>");
            response.body.replace(&data);
            flow.response = Some(response);
            JsInjectionStage::new(false, 1).on_response_body(&mut flow).await.unwrap();
            let response = flow.response.unwrap();
            assert_eq!(response.body.as_bytes(), data.as_slice());
            assert_eq!(response.headers, headers);
            assert!(!flow.metadata.script_injected);
        }
    }

    #[tokio::test]
    async fn navigation_including_form_posts_and_frames_still_gets_the_runtime() {
        for dest in ["document", "iframe", "frame"] {
            let mut flow = Flow::new(RequestParts::default());
            flow.request.method = http::Method::POST;
            flow.request.headers.insert("sec-fetch-dest", HeaderValue::from_static(dest));
            flow.request.headers.insert("sec-fetch-mode", HeaderValue::from_static("navigate"));
            let mut response = ResponseParts::default();
            response.headers.insert(CONTENT_TYPE, HeaderValue::from_static("Text/HTML; charset=utf-8"));
            response.body.replace(b"<html><head></head></html>");
            flow.response = Some(response);
            JsInjectionStage::new(false, 65536).on_response_body(&mut flow).await.unwrap();
            assert!(flow.metadata.script_injected);
        }
    }

    #[tokio::test]
    async fn on_response_body_injects_runtime_block_and_marks_injection() {
        let stage = JsInjectionStage::new(false, 16 * 1024 * 1024);
        let mut flow = Flow::new(RequestParts::default());
        flow.metadata.csp_nonce = Some("nonce-abc".to_string());
        flow.metadata.js_runtime_config = json!({
            "value": "</script>",
        });

        let mut response = ResponseParts::default();
        response.headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        response
            .body
            .replace(b"<!doctype html><html><head><title>x</title></head><body>ok</body></html>");
        flow.response = Some(response);

        stage.on_response_body(&mut flow).await.unwrap();

        let body = std::str::from_utf8(flow.response.as_ref().unwrap().body.as_bytes()).unwrap();
        assert!(body.contains("<script src=\"/__static/runtime.js\""));
        assert!(body.contains(" nonce=\"nonce-abc\""));
        assert!(body.contains("data-static-config-b64=\""));
        assert!(flow.metadata.script_injected);
        let response = flow.response.as_ref().unwrap();
        assert_eq!(
            response
                .headers
                .get(HeaderName::from_static(INJECTION_MARKER_HEADER))
                .and_then(|value| value.to_str().ok()),
            Some("1")
        );
    }

    #[tokio::test]
    async fn geolocation_does_not_create_a_duplicate_legacy_directive() {
        for legacy in [None, Some("camera 'self'")] {
            let mut flow = Flow::new(RequestParts::default());
            let mut response = ResponseParts::default();
            response.headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/html"));
            if let Some(value) = legacy {
                response.headers.insert("feature-policy", HeaderValue::from_static(value));
            }
            response.body.replace(b"<html><head></head><body>test</body></html>");
            flow.response = Some(response);
            JsInjectionStage::new(false, 65536).on_response_body(&mut flow).await.unwrap();
            let headers = &flow.response.unwrap().headers;
            assert_eq!(headers["permissions-policy"], "geolocation=()");
            assert_eq!(headers.get("feature-policy").map(|v| v.to_str().unwrap()), legacy);
        }
    }

    #[tokio::test]
    async fn geolocation_policy_honors_flag_and_preserves_other_directives() {
        let stage = JsInjectionStage::new(false, 16 * 1024 * 1024);
        for enabled in [false, true] {
            let mut flow = Flow::new(RequestParts::default());
            flow.metadata.js_runtime_config =
                json!({"fingerprint":{"enable_geolocation_spoof":enabled}});
            let mut response = ResponseParts::default();
            response
                .headers
                .insert(CONTENT_TYPE, HeaderValue::from_static("text/html"));
            response.headers.insert(
                "permissions-policy",
                HeaderValue::from_static("camera=(self), geolocation=(self)"),
            );
            response.headers.insert(
                "feature-policy",
                HeaderValue::from_static("camera 'self'; geolocation 'self'"),
            );
            response
                .body
                .replace(b"<html><head></head><body>fixture</body></html>");
            flow.response = Some(response);
            stage.on_response_body(&mut flow).await.unwrap();
            let headers = &flow.response.as_ref().unwrap().headers;
            assert_eq!(
                headers["permissions-policy"],
                if enabled {
                    "camera=(self), geolocation=()"
                } else {
                    "camera=(self), geolocation=(self)"
                }
            );
            assert_eq!(
                headers["feature-policy"],
                if enabled {
                    "camera 'self'; geolocation 'none'"
                } else {
                    "camera 'self'; geolocation 'self'"
                }
            );
            assert!(flow
                .metadata
                .js_runtime_config
                .get("geolocation_enforced")
                .is_none());
        }
    }

    #[tokio::test]
    async fn on_response_body_injects_before_first_script_when_script_precedes_head() {
        let stage = JsInjectionStage::new(false, 16 * 1024 * 1024);
        let mut flow = Flow::new(RequestParts::default());

        let mut response = ResponseParts::default();
        response
            .headers
            .insert(CONTENT_TYPE, HeaderValue::from_static("text/html"));
        response.body.replace(b"<!doctype html><html><script>window.pageFirst = true;</script><head><title>x</title></head><body>ok</body></html>");
        flow.response = Some(response);

        stage.on_response_body(&mut flow).await.unwrap();

        let body = std::str::from_utf8(flow.response.as_ref().unwrap().body.as_bytes()).unwrap();
        let injected_idx = body.find("<script src=\"/__static/runtime.js\"").unwrap();
        let page_script_idx = body
            .find("<script>window.pageFirst = true;</script>")
            .unwrap();
        assert!(injected_idx < page_script_idx);
    }

    #[tokio::test]
    async fn on_response_body_injects_before_existing_head_script() {
        let stage = JsInjectionStage::new(false, 16 * 1024 * 1024);
        let mut flow = Flow::new(RequestParts::default());

        let mut response = ResponseParts::default();
        response
            .headers
            .insert(CONTENT_TYPE, HeaderValue::from_static("text/html"));
        response.body.replace(b"<!doctype html><html><head><script src=\"/app.js\"></script><title>x</title></head><body>ok</body></html>");
        flow.response = Some(response);

        stage.on_response_body(&mut flow).await.unwrap();

        let body = std::str::from_utf8(flow.response.as_ref().unwrap().body.as_bytes()).unwrap();
        let injected_idx = body.find("<script src=\"/__static/runtime.js\"").unwrap();
        let page_script_idx = body.find("<script src=\"/app.js\"></script>").unwrap();
        assert!(injected_idx < page_script_idx);
    }

    #[tokio::test]
    async fn on_response_body_decodes_zstd_html_and_injects_runtime() {
        let stage = JsInjectionStage::new(false, 16 * 1024 * 1024);
        let mut flow = Flow::new(RequestParts::default());

        let html = b"<!doctype html><html><head><title>x</title></head><body>ok</body></html>";
        let encoded = zstd_encode_all(Cursor::new(html), 0).unwrap();

        let mut response = ResponseParts::default();
        response.headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        response
            .headers
            .insert(CONTENT_ENCODING, HeaderValue::from_static("zstd"));
        response.body.replace(&encoded);
        flow.response = Some(response);

        stage.on_response_body(&mut flow).await.unwrap();

        let response = flow.response.as_ref().unwrap();
        let body = std::str::from_utf8(response.body.as_bytes()).unwrap();
        assert!(body.contains("<script src=\"/__static/runtime.js\""));
        assert!(response.headers.get(CONTENT_ENCODING).is_none());
    }

    #[test]
    fn frame_constructor_uses_effective_eval_policy() {
        for policy in [
            "script-src 'self' 'nonce-page'",
            "default-src 'none'; script-src-elem 'self'",
            "script-src 'wasm-unsafe-eval' 'unsafe-inline'",
            "default-src 'unsafe-eval'; SCRIPT-SRC 'self'",
            "script-src; script-src 'unsafe-eval'",
            "script-src 'unsafe-eval', default-src 'self'",
            "script-src 'unsafe-eval'; require-trusted-types-for 'script'",
        ] {
            assert!(blocks_frame_constructor(policy), "{policy}");
        }
        for policy in [
            "img-src 'self'",
            "script-src-elem 'none'; script-src-attr 'none'",
            "default-src 'none'; script-src 'unsafe-eval'",
            "script-src 'UNSAFE-EVAL'; script-src 'none'",
            "default-src 'unsafe-eval', style-src 'self'",
        ] {
            assert!(!blocks_frame_constructor(policy), "{policy}");
        }
    }

    #[test]
    fn enforced_eval_restriction_is_scoped_to_the_document() {
        let meta = r#"<meta http-equiv="Content-Security-Policy" content="script-src &#39;self&#39;">"#;
        for (name, body, enabled) in [
            ("content-security-policy", "", false),
            ("content-security-policy-report-only", meta, false),
            ("content-security-policy-report-only", "", true),
        ] {
            let mut flow = Flow::new(RequestParts::default());
            flow.metadata.js_runtime_config = json!({"fingerprint":{"enable_iframe_protection":true}});
            let mut response = ResponseParts::default();
            response.headers.append(name, HeaderValue::from_static("img-src 'self'"));
            response.headers.append(name, HeaderValue::from_static("script-src 'self'"));
            flow.response = Some(response);
            JsInjectionStage::prepare_document_policy(&mut flow, body);
            assert_eq!(flow.metadata.js_runtime_config["fingerprint"]["enable_iframe_protection"], enabled);
            let headers = &flow.response.unwrap().headers;
            assert_eq!(headers.get_all(name).iter().last().unwrap(), "script-src 'self'");
        }
    }

    #[tokio::test]
    async fn trusted_types_limits_frame_bootstrap_only_for_enforcing_documents() {
        let stage = JsInjectionStage::new(false, 16 * 1024 * 1024);
        let meta = r#"<meta http-equiv="Content-Security-Policy" content="require-trusted-types-for &#39;script&#39;">"#;
        for (header, extra, enabled) in [
            ("content-security-policy", "", false),
            ("content-security-policy-report-only", meta, false),
            ("content-security-policy-report-only", "", true),
        ] {
            let mut flow = Flow::new(RequestParts::default());
            flow.metadata.js_runtime_config = json!({"fingerprint": {
                "enable_iframe_protection": true, "enable_canvas_spoof": true
            }});
            flow.metadata.csp_nonce = Some("origin".into());
            let mut response = ResponseParts::default();
            response.headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/html"));
            response.headers.append(header, HeaderValue::from_static("img-src 'self'"));
            response.headers.append(header, HeaderValue::from_static(
                "trusted-types example, REQUIRE-TRUSTED-TYPES-FOR 'script'"
            ));
            response.body.replace(format!("<html><head>{extra}</head><body></body></html>").as_bytes());
            flow.response = Some(response);
            stage.on_response_body(&mut flow).await.unwrap();
            assert!(flow.metadata.script_injected);
            let response = flow.response.unwrap();
            let body = std::str::from_utf8(response.body.as_bytes()).unwrap();
            let encoded = body.split_once("data-static-config-b64=\"").unwrap().1.split('"').next().unwrap();
            let config: serde_json::Value = serde_json::from_slice(&BASE64_STANDARD.decode(encoded).unwrap()).unwrap();
            assert_eq!(config["fingerprint"]["enable_iframe_protection"], enabled);
            assert_eq!(config["fingerprint"]["enable_canvas_spoof"], true);
            assert_eq!(response.headers.get_all(header).iter().count(), 2);
            assert!(body.contains(extra));
        }
    }

    #[test]
    fn frame_policy_checks_later_meta_even_after_nonce_discovery() {
        let mut flow = Flow::new(RequestParts::default());
        flow.metadata.js_runtime_config = json!({"enable_iframe_protection": true});
        let first = r#"<meta http-equiv="Content-Security-Policy" content="script-src 'nonce-first'">"#;
        let second = r#"<meta http-equiv="Content-Security-Policy" content="require-trusted-types-for 'script'">"#;
        JsInjectionStage::prepare_document_policy(&mut flow, &format!("{first}{second}"));
        assert_eq!(flow.metadata.csp_nonce.as_deref(), Some("first"));
        assert_eq!(flow.metadata.js_runtime_config["enable_iframe_protection"], false);
        assert!(!blocks_frame_constructor("trusted-types require-trusted-types-for"));
    }

    #[tokio::test]
    async fn meta_csp_is_preserved_in_the_injected_document_with_a_header_nonce() {
        let stage = JsInjectionStage::new(false, 16 * 1024 * 1024);
        let mut flow = Flow::new(RequestParts::default());
        flow.metadata.js_runtime_config = json!({});
        flow.metadata.csp_nonce = Some("header123".into());
        let mut response = ResponseParts::default();
        response.headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/html"));
        let tag = r#"<meta content='default-src &#39;none&#39;; style-src &#39;self&#39;' http-equiv="Content-Security-Policy">"#;
        response.body.replace(format!("<html><head>{tag}</head><body>ok</body></html>").as_bytes());
        flow.response = Some(response);
        stage.on_response_body(&mut flow).await.unwrap();
        let body = std::str::from_utf8(flow.response.as_ref().unwrap().body.as_bytes()).unwrap();
        assert!(flow.metadata.script_injected);
        assert_eq!(body.matches(tag).count(), 1);
        assert!(!body.contains("&amp;#39;"));
    }

    #[test]
    fn meta_csp_preserves_html_references_and_other_directives() {
        for quote in ["&#39;", "&#x27;", "&apos;", "&#00039;", "&amp;#39;"] {
            let tag = format!(
                r#"<meta http-equiv="Content-Security-Policy" content="default-src {quote}none{quote}; script-src {quote}nonce-original{quote}; style-src {quote}unsafe-inline{quote}; require-trusted-types-for {quote}script{quote}">"#
            );
            assert_eq!(rewrite_meta_csp_tags(&tag, "test"), tag);
        }
    }

    #[test]
    fn meta_csp_does_not_parse_partial_or_ambiguous_attribute_values() {
        for value in [
            "script-src 'nonce-outside' &unknown;",
            "script-src 'nonce-outside' &#39",
            "script-src 'nonce-outside' https://example.invalid/?a=1&amp;b=2",
        ] {
            let tag = format!(r#"<meta http-equiv="Content-Security-Policy" content="{value}">"#);
            assert_eq!(inspect_meta_csp(&tag).nonce, None);
            let plain = r#"<meta http-equiv="Content-Security-Policy" content="script-src 'nonce-plain'">"#;
            let both = format!("{tag}{plain}");
            assert_eq!(inspect_meta_csp(&both).nonce.as_deref(), Some("plain"));
            let result = rewrite_meta_csp_tags(&both, "test");
            assert!(result.starts_with(&tag));
            assert!(result.contains("'nonce-test'"));
        }
    }

    #[tokio::test]
    async fn on_response_body_rewrites_meta_csp_and_reuses_existing_nonce() {
        let stage = JsInjectionStage::new(false, 16 * 1024 * 1024);
        let mut flow = Flow::new(RequestParts::default());
        flow.metadata.js_runtime_config = json!({});

        let mut response = ResponseParts::default();
        response.headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        response.body.replace(
            b"<!doctype html><html><head><meta http-equiv=\"Content-Security-Policy\" content=\"script-src 'self' 'nonce-origin123'; worker-src 'self'\"><script src=\"/app.js\"></script></head><body>ok</body></html>",
        );
        flow.response = Some(response);

        stage.on_response_body(&mut flow).await.unwrap();

        let body = std::str::from_utf8(flow.response.as_ref().unwrap().body.as_bytes()).unwrap();
        assert!(body.contains("nonce=\"origin123\""));
        assert!(body.contains("worker-src 'self'"));
        assert_eq!(flow.metadata.csp_nonce.as_deref(), Some("origin123"));
    }

    #[tokio::test]
    async fn on_response_body_generates_nonce_for_meta_csp_without_one() {
        let stage = JsInjectionStage::new(false, 16 * 1024 * 1024);
        let mut flow = Flow::new(RequestParts::default());
        flow.metadata.js_runtime_config = json!({});

        let mut response = ResponseParts::default();
        response.headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        response.body.replace(
            b"<!doctype html><html><head><meta http-equiv=\"content-security-policy\" content=\"default-src 'self'; worker-src 'self'\"></head><body>ok</body></html>",
        );
        flow.response = Some(response);

        stage.on_response_body(&mut flow).await.unwrap();

        let nonce = flow
            .metadata
            .csp_nonce
            .clone()
            .expect("meta CSP should produce a nonce");
        let body = std::str::from_utf8(flow.response.as_ref().unwrap().body.as_bytes()).unwrap();
        assert!(body.contains(&format!("nonce=\"{nonce}\"")));
        assert!(body.contains(&format!("script-src 'self' 'nonce-{nonce}'")));
        assert!(body.contains("worker-src 'self'"));
    }

    #[tokio::test]
    async fn on_response_body_rejects_oversized_decompressed_html() {
        let stage = JsInjectionStage::new(false, 32);
        let mut flow = Flow::new(RequestParts::default());

        let html = b"<!doctype html><html><head><title>x</title></head><body>this body is intentionally too large</body></html>";
        let encoded = zstd_encode_all(Cursor::new(html), 0).unwrap();

        let mut response = ResponseParts::default();
        response.headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        response
            .headers
            .insert(CONTENT_ENCODING, HeaderValue::from_static("zstd"));
        response.body.replace(&encoded);
        flow.response = Some(response);

        let err = stage
            .on_response_body(&mut flow)
            .await
            .expect_err("oversized decompressed HTML should fail");

        assert!(err
            .to_string()
            .contains("decompressed HTML response body exceeds configured limit"));
    }

    #[test]
    fn decode_gzip_rejects_oversized_decompressed_html() {
        let stage = JsInjectionStage::new(false, 32);
        let encoded = gzip_encode(b"this body is intentionally too large");

        let err = stage
            .decode_gzip(&encoded)
            .expect_err("oversized gzip body should fail");

        assert!(err
            .to_string()
            .contains("decompressed HTML response body exceeds configured limit"));
    }

    #[test]
    fn decode_deflate_rejects_oversized_decompressed_html() {
        let stage = JsInjectionStage::new(false, 32);
        let encoded = deflate_encode(b"this body is intentionally too large");

        let err = stage
            .decode_deflate(&encoded)
            .expect_err("oversized deflate body should fail");

        assert!(err
            .to_string()
            .contains("decompressed HTML response body exceeds configured limit"));
    }

    #[test]
    fn decode_brotli_rejects_oversized_decompressed_html() {
        let stage = JsInjectionStage::new(false, 32);
        let encoded = brotli_encode(b"this body is intentionally too large");

        let err = stage
            .decode_brotli(&encoded)
            .expect_err("oversized brotli body should fail");

        assert!(err
            .to_string()
            .contains("decompressed HTML response body exceeds configured limit"));
    }

    #[test]
    fn decode_zstd_rejects_oversized_decompressed_html() {
        let stage = JsInjectionStage::new(false, 32);
        let encoded =
            zstd_encode_all(Cursor::new(b"this body is intentionally too large"), 0).unwrap();

        let err = stage
            .decode_zstd(&encoded)
            .expect_err("oversized zstd body should fail");

        assert!(err
            .to_string()
            .contains("decompressed HTML response body exceeds configured limit"));
    }
}

#[async_trait]
impl FlowStage for JsInjectionStage {
    async fn on_response_headers(&self, flow: &mut Flow) -> Result<()> {
        // A raw fragment and an injected navigation can share a URL. Keep
        // their cache keys separate without replacing origin Vary fields.
        if let Some(response) = flow.response.as_mut() {
            if response.has_html_type()
                && !flow.request.may_be_document()
                && !response.headers.get_all(http::header::VARY).iter().any(|v| v == "*")
            {
                response.headers.append(
                    http::header::VARY,
                    HeaderValue::from_static("Sec-Fetch-Dest, Sec-Fetch-Mode, Accept, X-Requested-With"),
                );
            }
        }
        Ok(())
    }

    async fn on_response_body(&self, flow: &mut Flow) -> Result<()> {
        if self.inject_worker(flow)? {
            return Ok(());
        }
        if !self.should_inject(flow)? {
            return Ok(());
        }

        let body_owned = {
            let response_ref = flow
                .response
                .as_ref()
                .expect("response checked in should_inject");
            std::str::from_utf8(response_ref.body.as_bytes())?.to_owned()
        };

        Self::prepare_document_policy(flow, &body_owned);
        // Request browser-enforced denial where the host supports this policy.
        // JS checks actual policy support and retains denial fallback otherwise.
        let fingerprint = flow
            .metadata
            .js_runtime_config
            .get("fingerprint")
            .unwrap_or(&flow.metadata.js_runtime_config);
        if fingerprint
            .get("enable_geolocation_spoof")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true)
        {
            let response = flow.response.as_mut().expect("response checked");
            let existing = response
                .headers
                .get_all("permissions-policy")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|value| value.split(','))
                .filter(|directive| {
                    directive.split('=').next().unwrap_or("").trim() != "geolocation"
                })
                .map(str::trim)
                .filter(|directive| !directive.is_empty())
                .collect::<Vec<_>>()
                .join(", ");
            let policy = if existing.is_empty() {
                "geolocation=()".to_string()
            } else {
                format!("{existing}, geolocation=()")
            };
            response
                .headers
                .insert("permissions-policy", HeaderValue::from_str(&policy)?);
            // Current engines use Permissions-Policy. Only tighten an
            // existing legacy geolocation rule. Adding a second rule on
            // every page causes conflicting-policy warnings in Chromium.
            if response.headers.get_all("feature-policy").iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|v| v.split(';'))
                .any(|d| d.split_ascii_whitespace().next() == Some("geolocation"))
            {
                let legacy = response
                    .headers
                    .get_all("feature-policy")
                    .iter()
                    .filter_map(|v| v.to_str().ok())
                    .flat_map(|value| value.split(';'))
                    .filter(|directive| directive.split_whitespace().next() != Some("geolocation"))
                    .map(str::trim)
                    .filter(|directive| !directive.is_empty())
                    .collect::<Vec<_>>()
                    .join("; ");
                let legacy = if legacy.is_empty() {
                    "geolocation 'none'".to_string()
                } else {
                    format!("{legacy}; geolocation 'none'")
                };
                response
                    .headers
                    .insert("feature-policy", HeaderValue::from_str(&legacy)?);
            }
        }

        let injection_block = self.build_injection_block(flow);

        let response = flow
            .response
            .as_mut()
            .expect("response checked in should_inject");

        let body = body_owned;
        let body_lower = body.to_ascii_lowercase();
        let strategy = self.choose_insertion_strategy(&body_lower);
        let wrapped_block = format!("<head>\n{}\n</head>\n", injection_block);

        let mut mutated = String::with_capacity(body.len() + wrapped_block.len());
        match strategy {
            InsertionStrategy::InsideHead(idx) => {
                let safe_idx = idx.min(body.len());
                let (head, tail) = body.split_at(safe_idx);
                mutated.push_str(head);
                mutated.push_str(&injection_block);
                mutated.push_str(tail);
            }
            InsertionStrategy::CreateHeadAt(idx) => {
                let safe_idx = idx.min(body.len());
                let (head, tail) = body.split_at(safe_idx);
                mutated.push_str(head);
                mutated.push_str(&wrapped_block);
                mutated.push_str(tail);
            }
            InsertionStrategy::PrependHead => {
                mutated.push_str(&wrapped_block);
                mutated.push_str(&body);
            }
        }

        if let Some(nonce) = flow.metadata.csp_nonce.as_deref() {
            mutated = Self::rewrite_meta_csp(&mutated, nonce);
        }

        response.body.replace(mutated.as_bytes());
        Self::mark_injected_response(response);
        flow.metadata.script_injected = true;

        if self.debug {
            tracing::debug!(%flow.id, "js_injection_applied" = true, bytes_added = injection_block.len());
        }

        Ok(())
    }
}