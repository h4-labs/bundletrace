use bt_core::redact::sha256_hex;
use bt_core::{Confidence, EndpointRecord, Finding, RouteSource, ScanReport, Severity};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconcileSummary {
    pub total_unique_routes: usize,
    pub matched_all: usize,
    pub matched_bundle_and_har: usize,
    pub shadow_apis_count: usize,
    pub ghost_routes_count: usize,
    pub stale_spec_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconcileReport {
    pub summary: ReconcileSummary,
    pub shadow_apis: Vec<EndpointRecord>,
    pub ghost_routes: Vec<EndpointRecord>,
    pub stale_spec_routes: Vec<EndpointRecord>,
    pub matched_routes: Vec<EndpointRecord>,
    pub findings: Vec<Finding>,
}

/// Normalize path placeholders (`{id}`, `{uuid}`, `{param}`) to a common key for matching.
fn canonical_match_key(path: &str) -> String {
    path.split('/')
        .map(|seg| match seg {
            "{id}" | "{uuid}" | "{param}" => "{}",
            other => other,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn merge_endpoint(dst: &mut EndpointRecord, src: &EndpointRecord) {
    for s in &src.sources {
        if !dst.sources.contains(s) {
            dst.sources.push(*s);
        }
    }
    let merge_vec = |target: &mut Vec<String>, add: &[String]| {
        let mut set: BTreeSet<String> = target.drain(..).collect();
        set.extend(add.iter().cloned());
        *target = set.into_iter().collect();
    };
    merge_vec(&mut dst.auth_schemes, &src.auth_schemes);
    merge_vec(&mut dst.query_keys, &src.query_keys);
    merge_vec(&mut dst.body_keys, &src.body_keys);
    merge_vec(&mut dst.response_keys, &src.response_keys);
    let mut codes: BTreeSet<u16> = dst.status_codes.drain(..).collect();
    codes.extend(src.status_codes.iter().copied());
    dst.status_codes = codes.into_iter().collect();
    for loc in &src.locations {
        if !dst.locations.contains(loc) && dst.locations.len() < 12 {
            dst.locations.push(loc.clone());
        }
    }
    if dst.host.is_none() {
        dst.host = src.host.clone();
    }
    if dst.scheme.is_none() {
        dst.scheme = src.scheme.clone();
    }
    if dst.method == "ANY" && src.method != "ANY" {
        dst.method = src.method.clone();
    }
    dst.seen_in_bundle |= src.seen_in_bundle;
    dst.seen_in_har |= src.seen_in_har;
    dst.seen_in_openapi |= src.seen_in_openapi;
}

/// Reconcile static bundle endpoints, passive HAR observations, and declared OpenAPI paths.
pub fn reconcile_surfaces(
    report: &mut ScanReport,
    har_endpoints: &[EndpointRecord],
    openapi_endpoints: &[EndpointRecord],
) -> ReconcileReport {
    let mut by_key: BTreeMap<(String, String), EndpointRecord> = BTreeMap::new();
    let mut path_to_keys: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();

    let insert_ep = |map: &mut BTreeMap<(String, String), EndpointRecord>,
                     index: &mut BTreeMap<String, Vec<(String, String)>>,
                     ep: &EndpointRecord| {
        let pkey = canonical_match_key(&ep.path_template);
        let method = ep.method.to_ascii_uppercase();
        let exact = (method.clone(), pkey.clone());
        if let Some(existing) = map.get_mut(&exact) {
            merge_endpoint(existing, ep);
            return;
        }
        // Align wildcard `ANY` bundle entries with concrete HAR/OpenAPI methods on the same path.
        if method != "ANY" {
            let any_key = ("ANY".to_string(), pkey.clone());
            if let Some(mut any_ep) = map.remove(&any_key) {
                if let Some(list) = index.get_mut(&pkey) {
                    list.retain(|k| k != &any_key);
                }
                merge_endpoint(&mut any_ep, ep);
                map.insert(exact.clone(), any_ep);
                index.entry(pkey).or_default().push(exact);
                return;
            }
        } else if let Some(existing_keys) = index.get(&pkey) {
            if let Some(first_key) = existing_keys.first().cloned() {
                if let Some(existing) = map.get_mut(&first_key) {
                    merge_endpoint(existing, ep);
                    return;
                }
            }
        }
        let mut cloned = ep.clone();
        if cloned.sources.is_empty() {
            cloned.sources.push(RouteSource::StringLiteral);
        }
        map.insert(exact.clone(), cloned);
        index.entry(pkey).or_default().push(exact);
    };

    for ep in &report.endpoints {
        insert_ep(&mut by_key, &mut path_to_keys, ep);
    }
    for ep in har_endpoints {
        insert_ep(&mut by_key, &mut path_to_keys, ep);
    }
    for ep in openapi_endpoints {
        insert_ep(&mut by_key, &mut path_to_keys, ep);
    }

    let has_openapi = !openapi_endpoints.is_empty();
    let has_har = !har_endpoints.is_empty();

    let mut shadow_apis = Vec::new();
    let mut ghost_routes = Vec::new();
    let mut stale_spec_routes = Vec::new();
    let mut matched_routes = Vec::new();
    let mut findings = Vec::new();
    let mut matched_all = 0usize;
    let mut matched_bundle_and_har = 0usize;

    for ep in by_key.values() {
        if ep.seen_in_bundle && ep.seen_in_har && ep.seen_in_openapi {
            matched_all += 1;
        }
        if ep.seen_in_bundle && ep.seen_in_har {
            matched_bundle_and_har += 1;
        }
        if ep.seen_in_har && has_openapi && !ep.seen_in_openapi {
            shadow_apis.push(ep.clone());
            let loc = ep.locations.first();
            let fp = sha256_hex(
                format!("BT-API-SHADOW-001|{}|{}", ep.method, ep.path_template).as_bytes(),
            );
            findings.push(Finding {
                id: format!("BT-API-SHADOW-001-{}", &fp[..8]),
                rule_id: "BT-API-SHADOW-001".to_string(),
                title: "Shadow API observed in HAR but missing from OpenAPI".to_string(),
                severity: Severity::High,
                confidence: Confidence::High,
                category: "api-inventory".to_string(),
                cwe: Some("CWE-1059".to_string()),
                owasp_api: Some("API9:2023".to_string()),
                file: loc.map(|l| l.file.clone()).unwrap_or_else(|| "capture.har".to_string()),
                line: loc.map(|l| l.line).unwrap_or(1),
                col: 1,
                snippet: format!("{} {}", ep.method, ep.path_template),
                message: format!(
                    "Endpoint '{} {}' appeared in passive HAR traffic (statuses {:?}) but is absent from the provided OpenAPI contract.",
                    ep.method, ep.path_template, ep.status_codes
                ),
                remediation: "Document the route in OpenAPI with explicit auth requirements, or retire it if unused.".to_string(),
                taint_chain: None,
                fingerprint: fp,
            });
        } else if ep.seen_in_bundle && !ep.seen_in_openapi && !ep.seen_in_har {
            if has_openapi || has_har {
                ghost_routes.push(ep.clone());
                let loc = ep.locations.first();
                let fp = sha256_hex(
                    format!("BT-API-GHOST-001|{}|{}", ep.method, ep.path_template).as_bytes(),
                );
                findings.push(Finding {
                    id: format!("BT-API-GHOST-001-{}", &fp[..8]),
                    rule_id: "BT-API-GHOST-001".to_string(),
                    title: "Undocumented route present in client bundle".to_string(),
                    severity: Severity::Low,
                    confidence: ep.confidence,
                    category: "api-inventory".to_string(),
                    cwe: Some("CWE-1059".to_string()),
                    owasp_api: Some("API9:2023".to_string()),
                    file: loc.map(|l| l.file.clone()).unwrap_or_else(|| "bundle.js".to_string()),
                    line: loc.map(|l| l.line).unwrap_or(1),
                    col: 1,
                    snippet: format!("{} {}", ep.method, ep.path_template),
                    message: format!(
                        "Route '{} {}' was extracted from client JS but not seen in OpenAPI/HAR.",
                        ep.method, ep.path_template
                    ),
                    remediation: "Verify whether this route is active on the server, gated by auth, or dead code safe to strip.".to_string(),
                    taint_chain: None,
                    fingerprint: fp,
                });
            } else {
                matched_routes.push(ep.clone());
            }
        } else if ep.seen_in_openapi && !ep.seen_in_bundle && !ep.seen_in_har {
            stale_spec_routes.push(ep.clone());
        } else {
            matched_routes.push(ep.clone());
        }
    }

    report.endpoints = by_key.into_values().collect();
    report.findings.extend(findings.clone());

    ReconcileReport {
        summary: ReconcileSummary {
            total_unique_routes: report.endpoints.len(),
            matched_all,
            matched_bundle_and_har,
            shadow_apis_count: shadow_apis.len(),
            ghost_routes_count: ghost_routes.len(),
            stale_spec_count: stale_spec_routes.len(),
        },
        shadow_apis,
        ghost_routes,
        stale_spec_routes,
        matched_routes,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_core::{ScanStats, ToolMeta};

    fn base_report(eps: Vec<EndpointRecord>) -> ScanReport {
        ScanReport {
            schema_version: "1.0.0".into(),
            tool: ToolMeta::default(),
            generated_at: "2026-12-25T00:00:00Z".into(),
            target: "dist".into(),
            artifact_kind: bt_core::ArtifactKind::WebBundle,
            target_digest_sha256: "abc".into(),
            components: vec![],
            endpoints: eps,
            ipc_channels: vec![],
            ipc_bridges: vec![],
            webmcp_tools: vec![],
            server_actions: vec![],
            crypto_assets: vec![],
            external_services: vec![],
            bundlers: vec![],
            native_binaries: vec![],
            electron_binary: None,
            extension: None,
            findings: vec![],
            vex_assessments: vec![],
            stats: ScanStats::default(),
            limitations: vec![],
        }
    }

    #[test]
    fn detects_shadow_and_ghost_routes_across_placeholder_styles() {
        let bundle_ep = EndpointRecord {
            id: "b1".into(),
            method: "ANY".into(),
            path_template: "/api/users/{param}".into(),
            host: None,
            scheme: None,
            sources: vec![RouteSource::Fetch],
            auth_schemes: vec![],
            query_keys: vec![],
            body_keys: vec![],
            response_keys: vec![],
            status_codes: vec![],
            locations: vec![],
            confidence: Confidence::High,
            seen_in_bundle: true,
            seen_in_har: false,
            seen_in_openapi: false,
        };
        let ghost_ep = EndpointRecord {
            id: "b2".into(),
            path_template: "/api/internal/debug".into(),
            ..bundle_ep.clone()
        };
        let har_ep = EndpointRecord {
            id: "h1".into(),
            method: "GET".into(),
            path_template: "/api/users/{id}".into(),
            seen_in_bundle: false,
            seen_in_har: true,
            sources: vec![RouteSource::Har],
            ..bundle_ep.clone()
        };
        let shadow_ep = EndpointRecord {
            id: "h2".into(),
            method: "POST".into(),
            path_template: "/api/admin/export".into(),
            ..har_ep.clone()
        };
        let spec_ep = EndpointRecord {
            id: "o1".into(),
            method: "GET".into(),
            path_template: "/api/users/{param}".into(),
            seen_in_bundle: false,
            seen_in_har: false,
            seen_in_openapi: true,
            sources: vec![RouteSource::OpenApi],
            ..bundle_ep.clone()
        };
        let mut rep = base_report(vec![bundle_ep, ghost_ep]);
        let rec = reconcile_surfaces(&mut rep, &[har_ep, shadow_ep], &[spec_ep]);
        assert_eq!(rec.summary.matched_all, 1);
        assert_eq!(rec.summary.shadow_apis_count, 1);
        assert_eq!(rec.summary.ghost_routes_count, 1);
        assert_eq!(rec.shadow_apis[0].path_template, "/api/admin/export");
        assert_eq!(rec.ghost_routes[0].path_template, "/api/internal/debug");
    }
}
