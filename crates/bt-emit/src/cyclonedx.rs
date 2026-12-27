use bt_core::redact::sha256_hex;
use bt_core::{Confidence, ScanReport};
use serde_json::{json, Value};
use std::collections::BTreeSet;

fn deterministic_urn_uuid(digest_hex: &str) -> String {
    let h = if digest_hex.len() >= 32 {
        digest_hex.to_string()
    } else {
        sha256_hex(digest_hex.as_bytes())
    };
    // Format deterministically as RFC 4122-shaped UUID v5/v4 nibble layout for CycloneDX serialNumber.
    format!(
        "urn:uuid:{}-{}-5{}-a{}-{}",
        &h[0..8],
        &h[8..12],
        &h[13..16],
        &h[17..20],
        &h[20..32]
    )
}

fn license_choice_entry(raw: &str) -> Value {
    let trimmed = raw.trim();
    if trimmed.contains(" OR ") || trimmed.contains(" AND ") || trimmed.contains(" WITH ") {
        return json!({"expression": trimmed});
    }
    let clean = trimmed.trim_matches(['(', ')']);
    if crate::spdx::is_valid_spdx_simple(clean) || clean.eq_ignore_ascii_case("curl") {
        json!({"license": {"id": if clean.eq_ignore_ascii_case("curl") { "curl" } else { clean }}})
    } else {
        json!({"license": {"name": trimmed}})
    }
}

fn unique_bom_ref(base: String, used: &mut BTreeSet<String>) -> String {
    if used.insert(base.clone()) {
        return base;
    }
    let mut i = 2u32;
    loop {
        let candidate = format!("{base}-{i}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        i += 1;
    }
}

/// Emit CycloneDX 1.7 (ECMA-424 2nd edition) containing SBOM, SaaS-BOM services, and CBOM crypto assets.
pub fn emit_cyclonedx_1_7(report: &ScanReport, tlp: &str) -> Value {
    let tlp_upper = match tlp.to_ascii_uppercase().as_str() {
        "RED" | "AMBER+STRICT" | "AMBER" | "GREEN" | "CLEAR" => tlp.to_ascii_uppercase(),
        _ => "CLEAR".to_string(),
    };

    let mut components: Vec<Value> = Vec::new();
    let mut seen_comp = BTreeSet::new();
    let mut used_refs = BTreeSet::new();
    let mut comp_ref_map: std::collections::BTreeMap<(String, String), String> =
        std::collections::BTreeMap::new();

    for c in &report.components {
        let key = format!(
            "{}|{}|{}",
            c.name,
            c.version.as_deref().unwrap_or(""),
            c.source
        );
        if !seen_comp.insert(key) {
            continue;
        }
        let raw_ref = format!(
            "pkg-{}",
            &sha256_hex(
                format!(
                    "{}:{}:{}:{}",
                    c.name,
                    c.version.as_deref().unwrap_or(""),
                    c.source,
                    c.file
                )
                .as_bytes()
            )[..12]
        );
        let bom_ref = unique_bom_ref(raw_ref, &mut used_refs);
        comp_ref_map
            .entry((c.name.clone(), c.version.clone().unwrap_or_default()))
            .or_insert_with(|| bom_ref.clone());
        let mut obj = json!({
            "type": "library",
            "bom-ref": bom_ref,
            "name": c.name,
            "properties": [
                {"name": "bundletrace:source", "value": c.source},
                {"name": "bundletrace:confidence", "value": match c.confidence { Confidence::High => "high", Confidence::Heuristic => "heuristic" }},
                {"name": "bundletrace:file", "value": c.file}
            ]
        });
        if let Some(v) = &c.version {
            obj["version"] = Value::String(v.clone());
        }
        if let Some(p) = &c.purl {
            obj["purl"] = Value::String(p.clone());
        }
        if let Some(lic) = &c.license {
            if !lic.trim().is_empty() {
                obj["licenses"] = json!([license_choice_entry(lic)]);
            }
        }
        if let Some(hash) = &c.sha256 {
            obj["hashes"] = json!([{"alg": "SHA-256", "content": hash}]);
        }
        components.push(obj);
    }

    // CycloneDX 1.7 CBOM entries: type = "cryptographic-asset" with cryptoProperties.
    let mut seen_crypto = BTreeSet::new();
    for ca in &report.crypto_assets {
        let key = format!("{}|{}|{}", ca.algorithm, ca.primitive, ca.file);
        if !seen_crypto.insert(key) {
            continue;
        }
        let mut alg_props = json!({
            "primitive": ca.primitive,
            "parameterSetIdentifier": ca.algorithm,
        });
        if let Some(bits) = ca.key_length {
            alg_props["classicalSecurityLevel"] = json!(bits);
        }
        let bom_ref = unique_bom_ref(format!("crypto-{}", ca.id), &mut used_refs);
        components.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": bom_ref,
            "name": ca.algorithm,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": alg_props
            },
            "evidence": {
                "occurrences": [
                    { "location": format!("{}:{}:{}", ca.file, ca.line, ca.col) }
                ]
            },
            "properties": [
                {"name": "bundletrace:weak", "value": if ca.is_weak { "true" } else { "false" }},
                {"name": "bundletrace:pqc-status", "value": ca.pqc_status},
                {"name": "bundletrace:note", "value": ca.note}
            ]
        }));
    }

    // CycloneDX SaaS-BOM services for discovered external hosts.
    let services: Vec<Value> = report
        .external_services
        .iter()
        .map(|s| {
            let endpoints: Vec<String> = if s.sample_paths.is_empty() {
                vec![format!("{}://{}", s.scheme, s.host)]
            } else {
                s.sample_paths
                    .iter()
                    .take(10)
                    .map(|p| format!("{}://{}{}", s.scheme, s.host, p))
                    .collect()
            };
            let bom_ref = unique_bom_ref(
                format!(
                    "svc-{}",
                    &sha256_hex(format!("{}://{}", s.scheme, s.host).as_bytes())[..12]
                ),
                &mut used_refs,
            );
            json!({
                "bom-ref": bom_ref,
                "name": s.host,
                "endpoints": endpoints,
                "x-trust-boundary": true,
                "properties": [
                    {"name": "bundletrace:category", "value": s.category},
                    {"name": "bundletrace:endpoint-count", "value": s.endpoint_count.to_string()},
                    {"name": "bundletrace:sources", "value": s.sources.join(",")}
                ]
            })
        })
        .collect();

    let vulnerabilities: Vec<Value> = report
        .vex_assessments
        .iter()
        .map(|v| {
            let mut analysis = json!({
                "state": v.status.cyclonedx_state(),
                "detail": v.impact_statement,
            });
            if v.status == bt_core::VexStatus::NotAffected {
                let cdx_just = match v.justification.as_deref() {
                    Some("component_not_present") => "code_not_present",
                    Some("inline_mitigations_already_exist") => "protected_by_mitigating_control",
                    _ => "code_not_reachable",
                };
                analysis["justification"] = Value::String(cdx_just.to_string());
            }
            let target_ref = comp_ref_map
                .get(&(v.component.clone(), v.version.clone()))
                .cloned()
                .unwrap_or_else(|| {
                    v.purl
                        .clone()
                        .unwrap_or_else(|| format!("{}@{}", v.component, v.version))
                });
            json!({
                "id": v.vuln_id,
                "source": { "name": "bundletrace-offline-advisories" },
                "description": v.summary,
                "recommendation": format!("Upgrade {} to {} or later.", v.component, v.fixed_version),
                "ratings": [{
                    "severity": v.severity.as_str(),
                    "method": "other"
                }],
                "analysis": analysis,
                "affects": [{ "ref": target_ref }]
            })
        })
        .collect();

    let mut doc = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": deterministic_urn_uuid(&report.target_digest_sha256),
        "version": 1,
        "metadata": {
            "timestamp": report.generated_at,
            "distributionConstraints": {
                "tlp": tlp_upper
            },
            "tools": {
                "components": [{
                    "type": "application",
                    "name": report.tool.name,
                    "version": report.tool.version,
                    "publisher": "h4-labs"
                }]
            },
            "component": {
                "type": "application",
                "name": report.target,
                "hashes": [{
                    "alg": "SHA-256",
                    "content": report.target_digest_sha256
                }],
                "properties": [
                    {"name": "bundletrace:artifact-kind", "value": report.artifact_kind.to_string()}
                ]
            }
        },
        "components": components,
        "services": services,
        "properties": [
            {"name": "bundletrace:endpoints-count", "value": report.endpoints.len().to_string()},
            {"name": "bundletrace:ipc-channels-count", "value": report.ipc_channels.len().to_string()},
            {"name": "bundletrace:webmcp-tools-count", "value": report.webmcp_tools.len().to_string()},
            {"name": "bundletrace:server-actions-count", "value": report.server_actions.len().to_string()},
            {"name": "bundletrace:findings-count", "value": report.findings.len().to_string()}
        ]
    });
    if !vulnerabilities.is_empty() {
        doc["vulnerabilities"] = Value::Array(vulnerabilities);
    }
    doc
}
