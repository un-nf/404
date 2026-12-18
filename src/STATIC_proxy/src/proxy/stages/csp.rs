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

use anyhow::Result;
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD as BASE64_STANDARD_NO_PAD;
use http::header::CONTENT_SECURITY_POLICY;
use http::HeaderValue;
use rand::RngCore;
use rand::rngs::OsRng;

use crate::proxy::flow::{Flow, ResponseParts};

use super::FlowStage;

#[derive(Clone, Default)]
pub struct CspStage;

#[async_trait]
impl FlowStage for CspStage {
    async fn on_response_headers(&self, flow: &mut Flow) -> Result<()> {
        let response = match flow.response.as_ref() {
            Some(response) => response,
            None => return Ok(()),
        };

        let csp_values: Vec<String> = response
            .headers
            .get_all(CONTENT_SECURITY_POLICY)
            .iter()
            .filter_map(|value| value.to_str().ok().map(|raw| raw.to_string()))
            .collect();

        if csp_values.is_empty() {
            return Ok(());
        }

        if let Some(nonce) = csp_values.iter().find_map(|value| extract_existing_nonce(value)) {
            flow.metadata.csp_nonce = Some(nonce);
            return Ok(());
        }

        flow.metadata.csp_nonce = Some(generate_proxy_nonce());

        Ok(())
    }

    async fn on_response_finalized(&self, flow: &mut Flow) -> Result<()> {
        if !flow.metadata.script_injected {
            return Ok(());
        }

        let Some(nonce) = flow.metadata.csp_nonce.as_deref() else {
            return Ok(());
        };

        let Some(response) = flow.response.as_mut() else {
            return Ok(());
        };

        rewrite_csp_headers_for_injected_nonce(response, nonce)?;
        Ok(())
    }
}

pub(crate) fn generate_proxy_nonce() -> String {
    let mut nonce_bytes = [0u8; 18];
    OsRng.fill_bytes(&mut nonce_bytes);
    BASE64_STANDARD_NO_PAD.encode(nonce_bytes)
}

pub(crate) fn extract_existing_nonce(csp: &str) -> Option<String> {
    for directive in csp.split(';') {
        let directive = directive.trim();
        if directive.is_empty() {
            continue;
        }

        let name = directive
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if name != "script-src" && name != "script-src-elem" {
            continue;
        }

        for token in directive.split_whitespace().skip(1) {
            if let Some(value) = nonce_value(token) {
                return Some(value.to_owned());
            }
        }
    }

    None
}

// A nonce read from the origin may also become an HTML attribute.
fn nonce_value(token: &str) -> Option<&str> {
    let quoted = token.strip_prefix('\'')?.strip_suffix('\'')?;
    if !quoted.get(..6)?.eq_ignore_ascii_case("nonce-") {
        return None;
    }
    let value = &quoted[6..];
    let data = value.trim_end_matches('=');
    (!data.is_empty()
        && value.len() - data.len() <= 2
        && data.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_')))
        .then_some(value)
}

fn rewrite_csp_headers_for_injected_nonce(response: &mut ResponseParts, nonce: &str) -> Result<()> {
    let values = response
        .headers
        .get_all(CONTENT_SECURITY_POLICY)
        .iter()
        .filter_map(|value| value.to_str().ok().map(|raw| raw.to_string()))
        .collect::<Vec<_>>();

    if values.is_empty() {
        return Ok(());
    }

    response.headers.remove(CONTENT_SECURITY_POLICY);
    for value in values {
        let rewritten = rewrite_policy_for_injected_nonce(&value, nonce);
        let header = HeaderValue::from_str(&rewritten)?;
        response.headers.append(CONTENT_SECURITY_POLICY, header);
    }

    Ok(())
}

pub(crate) fn rewrite_policy_for_injected_nonce(csp: &str, nonce: &str) -> String {
    // Each comma-separated CSP is enforced independently.
    csp.split(',')
        .map(|policy| rewrite_one_policy(policy, nonce))
        .collect::<Vec<_>>()
        .join(",")
}

fn rewrite_one_policy(policy: &str, nonce: &str) -> String {
    // Only the effective directive for script elements governs the
    // same-origin runtime. Do not change event handlers or worker sources.
    let directives: Vec<_> = policy.split(';').collect();
    for name in ["script-src-elem", "script-src", "default-src"] {
        let Some(index) = directives.iter().position(|d| {
            d.split_ascii_whitespace().next().is_some_and(|k| k.eq_ignore_ascii_case(name))
        }) else {
            continue;
        };
        let sources: Vec<_> = directives[index].split_ascii_whitespace().skip(1).collect();
        // CSP3 section 6.7.3.2: adding a nonce can disable the site's own inline
        // scripts. Leave such policies untouched, even when they block us.
        if sources.iter().any(|s| s.eq_ignore_ascii_case("'unsafe-inline'"))
            || sources.iter().any(|s| nonce_value(s) == Some(nonce))
        {
            return policy.to_owned();
        }

        let mut tokens = vec![if name == "default-src" { "script-src" } else { name }];
        tokens.extend(sources.into_iter().filter(|s| !is_none_token(s)));
        let replacement = format!("{} 'nonce-{nonce}'", tokens.join(" "));
        if name == "default-src" {
            return format!("{}; {replacement}", policy.trim_end().trim_end_matches(';'));
        }
        let mut result = directives;
        result[index] = &replacement;
        return result.join("; ");
    }
    policy.to_owned()
}

fn is_none_token(token: &str) -> bool {
    token.trim().trim_matches('"').eq_ignore_ascii_case("'none'")
        || token.trim().eq_ignore_ascii_case("none")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::flow::{Flow, RequestParts, ResponseParts};
    use http::header::CONTENT_SECURITY_POLICY_REPORT_ONLY;

    #[test]
    fn extract_existing_nonce_reads_script_directives_only() {
        assert_eq!(
            extract_existing_nonce("default-src 'self'; script-src 'self' 'nonce-origin123' https://cdn.example"),
            Some("origin123".to_string())
        );
        assert_eq!(extract_existing_nonce("default-src 'self' 'nonce-ignoreme'"), None);
    }

    #[tokio::test]
    async fn on_response_headers_generates_nonce_without_rewriting_policy() {
        let mut flow = Flow::new(RequestParts::default());
        let mut response = ResponseParts::default();
        response.headers.insert(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("script-src 'self' 'unsafe-inline' https://cdn.example"),
        );
        flow.response = Some(response);

        let stage = CspStage;
        stage.on_response_headers(&mut flow).await.unwrap();

        assert_eq!(
            flow.response
                .as_ref()
                .unwrap()
                .headers
                .get(CONTENT_SECURITY_POLICY)
                .unwrap(),
            &HeaderValue::from_static("script-src 'self' 'unsafe-inline' https://cdn.example")
        );
        assert!(flow.metadata.csp_nonce.is_some());
    }

    #[tokio::test]
    async fn on_response_headers_reuses_origin_nonce_without_rewriting_policy() {
        let mut flow = Flow::new(RequestParts::default());
        let mut response = ResponseParts::default();
        response.headers.insert(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("script-src 'self' 'nonce-origin123' 'unsafe-inline' https://cdn.example"),
        );
        flow.response = Some(response);

        let stage = CspStage;
        stage.on_response_headers(&mut flow).await.unwrap();

        assert_eq!(
            flow.response
                .as_ref()
                .unwrap()
                .headers
                .get(CONTENT_SECURITY_POLICY)
                .unwrap(),
            &HeaderValue::from_static("script-src 'self' 'nonce-origin123' 'unsafe-inline' https://cdn.example")
        );
        assert_eq!(flow.metadata.csp_nonce.as_deref(), Some("origin123"));
    }

    #[tokio::test]
    async fn on_response_finalized_keeps_inline_scripts_working() {
        let mut flow = Flow::new(RequestParts::default());
        flow.metadata.script_injected = true;
        flow.metadata.csp_nonce = Some("fresh123".to_string());

        let mut response = ResponseParts::default();
        response.headers.insert(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("script-src 'self' 'unsafe-inline' https://cdn.example"),
        );
        flow.response = Some(response);

        let stage = CspStage;
        stage.on_response_finalized(&mut flow).await.unwrap();

        let rewritten = flow
            .response
            .as_ref()
            .unwrap()
            .headers
            .get(CONTENT_SECURITY_POLICY)
            .and_then(|value| value.to_str().ok())
            .unwrap();
        assert_eq!(rewritten, "script-src 'self' 'unsafe-inline' https://cdn.example");
        assert!(!rewritten.contains("worker-src"));
        assert!(!rewritten.contains("blob:"));
        assert!(!rewritten.contains("script-src-elem 'nonce-fresh123'"));
    }

    #[tokio::test]
    async fn on_response_finalized_does_not_touch_csp_when_injection_did_not_run() {
        let mut flow = Flow::new(RequestParts::default());
        flow.metadata.csp_nonce = Some("fresh123".to_string());

        let mut response = ResponseParts::default();
        response.headers.insert(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("script-src 'self' 'unsafe-inline' https://cdn.example"),
        );
        flow.response = Some(response);

        let stage = CspStage;
        stage.on_response_finalized(&mut flow).await.unwrap();

        assert_eq!(
            flow.response
                .as_ref()
                .unwrap()
                .headers
                .get(CONTENT_SECURITY_POLICY)
                .unwrap(),
            &HeaderValue::from_static("script-src 'self' 'unsafe-inline' https://cdn.example")
        );
    }

    #[tokio::test]
    async fn on_response_finalized_clones_default_src_when_script_src_is_missing() {
        let mut flow = Flow::new(RequestParts::default());
        flow.metadata.script_injected = true;
        flow.metadata.csp_nonce = Some("fresh123".to_string());

        let mut response = ResponseParts::default();
        response.headers.insert(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'self' https://cdn.example; connect-src 'self'"),
        );
        flow.response = Some(response);

        let stage = CspStage;
        stage.on_response_finalized(&mut flow).await.unwrap();

        let rewritten = flow
            .response
            .as_ref()
            .unwrap()
            .headers
            .get(CONTENT_SECURITY_POLICY)
            .and_then(|value| value.to_str().ok())
            .unwrap();
        assert!(rewritten.contains("default-src 'self' https://cdn.example"));
        assert!(rewritten.contains("script-src 'self' https://cdn.example 'nonce-fresh123'"));
        assert!(!rewritten.contains("worker-src"));
        assert!(!rewritten.contains("blob:"));
        assert!(!rewritten.contains("script-src-elem 'nonce-fresh123'"));
    }

    #[tokio::test]
    async fn on_response_finalized_preserves_existing_worker_sources() {
        let mut flow = Flow::new(RequestParts::default());
        flow.metadata.script_injected = true;
        flow.metadata.csp_nonce = Some("fresh123".to_string());

        let mut response = ResponseParts::default();
        response.headers.insert(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'self'; worker-src 'self' https://workers.example"),
        );
        flow.response = Some(response);

        let stage = CspStage;
        stage.on_response_finalized(&mut flow).await.unwrap();

        let rewritten = flow
            .response
            .as_ref()
            .unwrap()
            .headers
            .get(CONTENT_SECURITY_POLICY)
            .and_then(|value| value.to_str().ok())
            .unwrap();
        assert!(rewritten.contains("worker-src 'self' https://workers.example"));
        assert!(!rewritten.contains("blob:"));
    }

    #[test]
    fn preserve_inline_fallbacks_and_scope_script_element_changes() {
        for policy in [
            "DEFAULT-src 'self' 'UNSAFE-inline'",
            "script-src 'unsafe-inline' https://cdn.example",
            "script-src 'unsafe-inline'; script-src-elem 'self' 'unsafe-inline'",
            "script-src 'self' 'nonce-AbC'; object-src 'none'",
        ] {
            assert_eq!(rewrite_policy_for_injected_nonce(policy, "AbC"), policy);
        }
        let multiple = "script-src 'unsafe-inline'; script-src-elem https://cdn.example, default-src 'unsafe-inline'";
        let result = rewrite_policy_for_injected_nonce(multiple, "AbC");
        assert_eq!(result, "script-src 'unsafe-inline'; script-src-elem https://cdn.example 'nonce-AbC', default-src 'unsafe-inline'");
    }

    #[test]
    fn nonce_value_is_case_sensitive_and_safe_for_an_attribute() {
        for bad in ["'nonce-abc\"extra'", "nonce-raw", "'nonce-'","'nonc\u{00e9}-123'", "'nonce-a=b'"] {
            assert!(extract_existing_nonce(&format!("script-src {bad}")).is_none());
        }
        assert_eq!(nonce_value("'NONCE-aB+_/-=='"), Some("aB+_/-=="));
        let policy = rewrite_policy_for_injected_nonce("script-src 'nonce-aBC'", "abc");
        assert!(policy.contains("'nonce-abc'"));
    }

    #[test]
    fn report_only_policy_remains_untouched() {
        let mut flow = Flow::new(RequestParts::default());
        let mut response = ResponseParts::default();
        response.headers.insert(
            CONTENT_SECURITY_POLICY_REPORT_ONLY,
            HeaderValue::from_static("script-src 'self'; connect-src 'none'"),
        );
        flow.response = Some(response);

        assert_eq!(
            flow.response
                .as_ref()
                .unwrap()
                .headers
                .get(CONTENT_SECURITY_POLICY_REPORT_ONLY)
                .unwrap(),
            &HeaderValue::from_static("script-src 'self'; connect-src 'none'")
        );
        assert!(flow.metadata.csp_nonce.is_none());
    }
}
