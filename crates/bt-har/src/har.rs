use bt_core::redact::{detect_secret, is_secret_key, redact_url, scrub_text, sha256_hex};
use bt_core::util::{normalize_route_path, parse_host_scheme};
use bt_core::{
    Confidence, EndpointRecord, Finding, RouteSource, ScanLimits, Severity, SourceLocation,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use thiserror::Error;
use url::Url;

#[derive(Debug, Error)]
pub enum HarError {
    #[error("failed to read HAR file '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("HAR file exceeds max_har_bytes ({limit} bytes)")]
    TooLarge { limit: u64 },
    #[error("invalid HAR JSON: {0}")]
    Json(String),
}

#[derive(Debug, Default)]
pub struct HarParseResult {
    pub endpoints: Vec<EndpointRecord>,
    pub findings: Vec<Finding>,
    pub entries_parsed: usize,
    pub warnings: Vec<String>,
}

pub fn parse_har_file(path: &Path, limits: &ScanLimits) -> Result<HarParseResult, HarError> {
    let meta = fs::metadata(path).map_err(|e| HarError::Io {
        path: path.display().to_string(),
        source: e,
    })?;
    if meta.len() > limits.max_har_bytes {
        return Err(HarError::TooLarge {
            limit: limits.max_har_bytes,
        });
    }
    let bytes = fs::read(path).map_err(|e| HarError::Io {
        path: path.display().to_string(),
        source: e,
    })?;
    let label = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("capture.har");
    parse_har_bytes(&bytes, label, limits)
}

#[derive(Default)]
struct EndpointAgg {
    method: String,
    path_template: String,
    host: Option<String>,
    scheme: Option<String>,
    auth_schemes: BTreeSet<String>,
    query_keys: BTreeSet<String>,
    body_keys: BTreeSet<String>,
    response_keys: BTreeSet<String>,
    status_codes: BTreeSet<u16>,
    first_entry: u32,
}

fn is_static_asset_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    for ext in [
        ".css", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".woff", ".woff2",
        ".ttf", ".eot", ".map", ".mp4", ".webm", ".mp3",
    ] {
        if lower.ends_with(ext) {
            return true;
        }
    }
    false
}

fn is_localhost_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h == "localhost" || h == "127.0.0.1" || h == "::1" || h.ends_with(".localhost")
}

fn collect_top_json_keys(text: &str) -> (BTreeSet<String>, Option<(&'static str, String)>) {
    let mut keys = BTreeSet::new();
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > 2 * 1024 * 1024 {
        return (keys, None);
    }
    if !(trimmed.starts_with('{') || trimmed.starts_with('[')) {
        return (keys, None);
    }
    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
        return (keys, None);
    };
    let mut secret_hit: Option<(&'static str, String)> = None;
    match &val {
        Value::Object(map) => {
            for (k, v) in map.iter().take(64) {
                keys.insert(k.clone());
                if secret_hit.is_none() {
                    if let Value::String(s) = v {
                        if let Some(m) = detect_secret(s) {
                            secret_hit = Some((m.kind, format!("{k}:{}", m.hint)));
                        }
                    }
                }
            }
        }
        Value::Array(arr) => {
            if let Some(Value::Object(map)) = arr.first() {
                for k in map.keys().take(64) {
                    keys.insert(k.clone());
                }
            }
        }
        _ => {}
    }
    (keys, secret_hit)
}

#[allow(clippy::too_many_arguments)]
fn make_finding(
    rule_id: &str,
    title: &str,
    severity: Severity,
    category: &str,
    cwe: &str,
    owasp: Option<&str>,
    file: &str,
    entry_idx: u32,
    snippet: String,
    message: String,
    remediation: &str,
) -> Finding {
    let fp = sha256_hex(format!("{rule_id}|{file}|{snippet}").as_bytes());
    Finding {
        id: format!("{rule_id}-{}", &fp[..10]),
        rule_id: rule_id.to_string(),
        title: title.to_string(),
        severity,
        confidence: Confidence::High,
        category: category.to_string(),
        cwe: Some(cwe.to_string()),
        owasp_api: owasp.map(str::to_string),
        file: file.to_string(),
        line: entry_idx,
        col: 1,
        snippet: scrub_text(&snippet),
        message,
        remediation: remediation.to_string(),
        taint_chain: None,
        fingerprint: fp,
    }
}

pub fn parse_har_bytes(
    bytes: &[u8],
    source_label: &str,
    limits: &ScanLimits,
) -> Result<HarParseResult, HarError> {
    if bytes.len() as u64 > limits.max_har_bytes {
        return Err(HarError::TooLarge {
            limit: limits.max_har_bytes,
        });
    }
    let root: Value = serde_json::from_slice(bytes).map_err(|e| HarError::Json(e.to_string()))?;
    let Some(entries) = root
        .get("log")
        .and_then(|l| l.get("entries"))
        .and_then(Value::as_array)
    else {
        return Ok(HarParseResult {
            warnings: vec!["HAR JSON missing log.entries array".to_string()],
            ..Default::default()
        });
    };

    let mut result = HarParseResult::default();
    let mut aggs: BTreeMap<(String, Option<String>, String), EndpointAgg> = BTreeMap::new();
    let mut seen_findings = BTreeSet::new();

    for (idx, entry) in entries.iter().enumerate() {
        if idx >= limits.max_har_entries {
            result.warnings.push(format!(
                "HAR entries truncated at limit={}",
                limits.max_har_entries
            ));
            break;
        }
        result.entries_parsed += 1;
        let entry_num = (idx + 1) as u32;
        let Some(req) = entry.get("request") else {
            continue;
        };
        let method = req
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("GET")
            .to_ascii_uppercase();
        let Some(raw_url) = req.get("url").and_then(Value::as_str) else {
            continue;
        };
        let (safe_url, query_keys_from_url, had_userinfo) = redact_url(raw_url);
        let parsed_url = Url::parse(raw_url).ok();
        let path_template = normalize_route_path(raw_url);
        if is_static_asset_path(&path_template) {
            continue;
        }
        let host_scheme = parse_host_scheme(raw_url);
        let (host, scheme) = match host_scheme {
            Some((h, s)) => (Some(h), Some(s)),
            None => (None, None),
        };

        let mut auth_schemes = BTreeSet::new();
        let mut has_next_action = false;
        let mut has_secret_header = false;
        if let Some(headers) = req.get("headers").and_then(Value::as_array) {
            for h in headers {
                let name = h
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let val = h.get("value").and_then(Value::as_str).unwrap_or("");
                match name.as_str() {
                    "authorization" | "proxy-authorization" => {
                        has_secret_header = true;
                        let lower_val = val.to_ascii_lowercase();
                        if lower_val.starts_with("bearer ") {
                            auth_schemes.insert("bearer".to_string());
                        } else if lower_val.starts_with("basic ") {
                            auth_schemes.insert("basic".to_string());
                        } else {
                            auth_schemes.insert("authorization".to_string());
                        }
                    }
                    "cookie" => {
                        has_secret_header = true;
                        auth_schemes.insert("cookie".to_string());
                    }
                    "x-api-key" | "api-key" | "apikey" => {
                        has_secret_header = true;
                        auth_schemes.insert("api-key".to_string());
                    }
                    "x-csrf-token" | "x-xsrf-token" => {
                        auth_schemes.insert("csrf".to_string());
                    }
                    "next-action" => {
                        has_next_action = true;
                        auth_schemes.insert("next-server-action".to_string());
                    }
                    _ => {}
                }
            }
        }

        // Collect query parameter names (never values).
        let mut qkeys = BTreeSet::new();
        for k in query_keys_from_url {
            qkeys.insert(k);
        }
        if let Some(qs) = req.get("queryString").and_then(Value::as_array) {
            for q in qs {
                if let Some(name) = q.get("name").and_then(Value::as_str) {
                    if !name.is_empty() {
                        qkeys.insert(name.to_string());
                    }
                }
            }
        }
        let secret_qkeys: Vec<String> =
            qkeys.iter().filter(|k| is_secret_key(k)).cloned().collect();

        // Check plaintext HTTP/WS transport with auth credentials.
        if let (Some(h), Some(s)) = (&host, &scheme) {
            if (s == "http" || s == "ws") && !is_localhost_host(h) && has_secret_header {
                let f = make_finding(
                    "BT-HAR-001",
                    "Credentials transmitted over plaintext transport",
                    Severity::High,
                    "transport-security",
                    "CWE-319",
                    Some("API2:2023"),
                    source_label,
                    entry_num,
                    format!("{method} {s}://{h}{path_template}"),
                    "HAR entry sends authentication headers or cookies over non-localhost HTTP/WS."
                        .to_string(),
                    "Enforce HTTPS/WSS with HSTS and reject plaintext credentialed requests.",
                );
                if seen_findings.insert(f.fingerprint.clone())
                    && result.findings.len() < limits.max_findings
                {
                    result.findings.push(f);
                }
            }
        }

        if !secret_qkeys.is_empty() {
            let f = make_finding(
                "BT-HAR-002",
                "Credential-like parameter in URL query string",
                Severity::High,
                "credential-exposure",
                "CWE-598",
                Some("API2:2023"),
                source_label,
                entry_num,
                format!("{method} {path_template} query_keys={}", secret_qkeys.join(",")),
                "Sensitive parameter name observed in URL query string (values redacted). Query strings leak via logs and Referer headers.".to_string(),
                "Move tokens and API keys to Authorization headers or HttpOnly cookies.",
            );
            if seen_findings.insert(f.fingerprint.clone())
                && result.findings.len() < limits.max_findings
            {
                result.findings.push(f);
            }
        }

        if had_userinfo {
            let f = make_finding(
                "BT-HAR-003",
                "Embedded userinfo in captured URL",
                Severity::High,
                "credential-exposure",
                "CWE-522",
                Some("API2:2023"),
                source_label,
                entry_num,
                format!("{method} {safe_url}"),
                "URL in HAR contains embedded userinfo (redacted).".to_string(),
                "Remove embedded credentials from URLs and use proper Authorization headers.",
            );
            if seen_findings.insert(f.fingerprint.clone())
                && result.findings.len() < limits.max_findings
            {
                result.findings.push(f);
            }
        }

        if has_next_action {
            let f = make_finding(
                "BT-HAR-004",
                "Next.js Server Action invoked over HTTP",
                Severity::Info,
                "nextjs-rsc",
                "CWE-200",
                Some("API9:2023"),
                source_label,
                entry_num,
                format!("{method} {path_template} [Next-Action]"),
                "Observed a Next-Action RPC request. Ensure authentication, authorization, and patched React Server Components dependencies (CVE-2025-55182).".to_string(),
                "Enforce per-action auth checks inside each Server Action and keep Next.js/react-server-dom-* patched.",
            );
            if seen_findings.insert(f.fingerprint.clone())
                && result.findings.len() < limits.max_findings
            {
                result.findings.push(f);
            }
        }

        let body_keys = req
            .get("postData")
            .and_then(|p| p.get("text"))
            .and_then(Value::as_str)
            .map(|t| collect_top_json_keys(t).0)
            .unwrap_or_default();

        let status = entry
            .get("response")
            .and_then(|r| r.get("status"))
            .and_then(Value::as_u64)
            .and_then(|s| u16::try_from(s).ok());

        let (resp_keys, resp_secret) = entry
            .get("response")
            .and_then(|r| r.get("content"))
            .and_then(|c| c.get("text"))
            .and_then(Value::as_str)
            .map(collect_top_json_keys)
            .unwrap_or_default();

        if let Some((kind, hint)) = resp_secret {
            let f = make_finding(
                "BT-HAR-005",
                "Credential pattern observed in JSON response body",
                Severity::Medium,
                "credential-exposure",
                "CWE-200",
                Some("API3:2023"),
                source_label,
                entry_num,
                format!("{method} {path_template} kind={kind} hint={hint}"),
                "Response payload matched a high-confidence credential pattern (value redacted).".to_string(),
                "Avoid returning raw API tokens, keys, or long-lived secrets in JSON API responses.",
            );
            if seen_findings.insert(f.fingerprint.clone())
                && result.findings.len() < limits.max_findings
            {
                result.findings.push(f);
            }
        }

        let key = (method.clone(), host.clone(), path_template.clone());
        let agg = aggs.entry(key).or_insert_with(|| EndpointAgg {
            method,
            path_template,
            host: host
                .or_else(|| parsed_url.and_then(|u| u.host_str().map(str::to_ascii_lowercase))),
            scheme,
            first_entry: entry_num,
            ..Default::default()
        });
        agg.auth_schemes.extend(auth_schemes);
        agg.query_keys.extend(qkeys);
        agg.body_keys.extend(body_keys);
        agg.response_keys.extend(resp_keys);
        if let Some(code) = status {
            agg.status_codes.insert(code);
        }
    }

    result.endpoints = aggs
        .into_values()
        .map(|a| {
            let id = sha256_hex(
                format!(
                    "har|{}|{}|{}",
                    a.method,
                    a.host.as_deref().unwrap_or(""),
                    a.path_template
                )
                .as_bytes(),
            )[..12]
                .to_string();
            EndpointRecord {
                id,
                method: a.method,
                path_template: a.path_template,
                host: a.host,
                scheme: a.scheme,
                sources: vec![RouteSource::Har],
                auth_schemes: a.auth_schemes.into_iter().collect(),
                query_keys: a.query_keys.into_iter().collect(),
                body_keys: a.body_keys.into_iter().collect(),
                response_keys: a.response_keys.into_iter().collect(),
                status_codes: a.status_codes.into_iter().collect(),
                locations: vec![SourceLocation {
                    file: source_label.to_string(),
                    line: a.first_entry,
                    col: 1,
                }],
                confidence: Confidence::High,
                seen_in_bundle: false,
                seen_in_har: true,
                seen_in_openapi: false,
            }
        })
        .collect();

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn parses_har_and_scrubs_secrets() {
        let fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF1234567890_xyz";
        let har = format!(
            r#"{{
              "log": {{
                "entries": [
                  {{
                    "request": {{
                      "method": "GET",
                      "url": "http://api.example.com/v1/users/42?token=super_secret_token_value&page=1",
                      "headers": [
                        {{"name": "Authorization", "value": "Bearer {fake_jwt}"}}
                      ],
                      "queryString": [{{"name": "token", "value": "super_secret_token_value"}}]
                    }},
                    "response": {{
                      "status": 200,
                      "content": {{"text": "{{\"id\":42,\"email\":\"a@b.c\"}}"}}
                    }}
                  }}
                ]
              }}
            }}"#
        );
        let parsed = parse_har_bytes(har.as_bytes(), "sample.har", &ScanLimits::default()).unwrap();
        assert_eq!(parsed.entries_parsed, 1);
        assert_eq!(parsed.endpoints.len(), 1);
        assert_eq!(parsed.endpoints[0].path_template, "/v1/users/{id}");
        assert!(parsed.endpoints[0]
            .auth_schemes
            .contains(&"bearer".to_string()));
        let dump = serde_json::to_string(&parsed.endpoints).unwrap()
            + &serde_json::to_string(&parsed.findings).unwrap();
        assert!(!dump.contains(fake_jwt));
        assert!(!dump.contains("super_secret_token_value"));
        assert!(parsed.findings.iter().any(|f| f.rule_id == "BT-HAR-001"));
        assert!(parsed.findings.iter().any(|f| f.rule_id == "BT-HAR-002"));
    }

    proptest! {
        #[test]
        fn never_panics_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = parse_har_bytes(&data, "fuzz.har", &ScanLimits::default());
        }
    }
}
