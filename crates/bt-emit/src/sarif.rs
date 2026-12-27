use bt_core::{Confidence, ScanReport};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Emit SARIF 2.1.0 compatible with GitHub Code Scanning.
pub fn emit_sarif_2_1(report: &ScanReport) -> Value {
    let mut rules_map: BTreeMap<String, Value> = BTreeMap::new();
    let mut results = Vec::new();

    for f in &report.findings {
        rules_map.entry(f.rule_id.clone()).or_insert_with(|| {
            let mut props = json!({
                "category": f.category,
                "security-severity": match f.severity {
                    bt_core::Severity::Critical => "9.5",
                    bt_core::Severity::High => "7.5",
                    bt_core::Severity::Medium => "5.0",
                    bt_core::Severity::Low => "2.5",
                    bt_core::Severity::Info => "1.0",
                }
            });
            let mut tags = vec!["security".to_string(), f.category.clone()];
            if let Some(cwe) = &f.cwe {
                tags.push(format!("external/cwe/{}", cwe.to_ascii_lowercase()));
            }
            props["tags"] = json!(tags);
            json!({
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": {"text": f.title},
                "help": {"text": f.remediation},
                "defaultConfiguration": {"level": f.severity.sarif_level()},
                "properties": props
            })
        });

        let mut props = json!({
            "severity": f.severity.as_str(),
            "confidence": match f.confidence { Confidence::High => "high", Confidence::Heuristic => "heuristic" }
        });
        if let Some(cwe) = &f.cwe {
            props["cwe"] = Value::String(cwe.clone());
        }
        if let Some(o) = &f.owasp_api {
            props["owaspApi"] = Value::String(o.clone());
        }
        if let Some(chain) = &f.taint_chain {
            props["taintChain"] = json!(chain);
        }
        if f.rule_id == "BT-CVE-001" {
            if let Some(cve) = f.title.split(':').next() {
                if let Some(vex) = report
                    .vex_assessments
                    .iter()
                    .find(|v| v.vuln_id == cve.trim())
                {
                    props["vexStatus"] = Value::String(vex.status.as_str().to_string());
                    if let Some(j) = &vex.justification {
                        props["vexJustification"] = Value::String(j.clone());
                    }
                }
            }
        }

        let mut result_obj = json!({
            "ruleId": f.rule_id,
            "level": f.severity.sarif_level(),
            "message": {"text": format!("{} ({})", f.message, f.snippet)},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.file},
                    "region": {
                        "startLine": f.line.max(1),
                        "startColumn": f.col.max(1)
                    }
                }
            }],
            "partialFingerprints": {
                "primaryLocationLineHash": f.fingerprint
            },
            "properties": props
        });
        if f.rule_id == "BT-IPC-003" {
            if let Some(ch) = f
                .snippet
                .strip_prefix("ipc:")
                .and_then(|s| s.split(" (").next())
            {
                if let Some(bridge) = report.ipc_bridges.iter().find(|b| b.channel == ch) {
                    if !bridge.callers.is_empty() {
                        let rel: Vec<Value> = bridge
                            .callers
                            .iter()
                            .take(5)
                            .enumerate()
                            .map(|(idx, loc)| {
                                json!({
                                    "id": idx + 1,
                                    "message": {"text": format!("Renderer/preload caller for IPC channel '{ch}'")},
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": loc.file},
                                        "region": {
                                            "startLine": loc.line.max(1),
                                            "startColumn": loc.col.max(1)
                                        }
                                    }
                                })
                            })
                            .collect();
                        result_obj["relatedLocations"] = Value::Array(rel);
                    }
                }
            }
        }
        results.push(result_obj);
    }

    let rules: Vec<Value> = rules_map.into_values().collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": report.tool.name,
                    "version": report.tool.version,
                    "informationUri": "https://github.com/h4-labs/bundletrace",
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}
