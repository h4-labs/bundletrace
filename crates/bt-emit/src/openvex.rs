use bt_core::{ScanReport, VexStatus};
use serde_json::{json, Value};

/// Emit an OpenVEX v0.2.0 document linking offline advisory findings to static reachability status.
pub fn emit_openvex_0_2(report: &ScanReport) -> Value {
    let doc_id = format!(
        "https://github.com/h4-labs/bundletrace/vex/{}",
        &report.target_digest_sha256[..report.target_digest_sha256.len().min(16)]
    );

    let statements: Vec<Value> = report
        .vex_assessments
        .iter()
        .map(|v| {
            let mut identifiers = json!({});
            if let Some(p) = &v.purl {
                identifiers["purl"] = Value::String(p.clone());
            }
            let product_id = v
                .purl
                .clone()
                .unwrap_or_else(|| format!("{}@{}", v.component, v.version));
            let mut stmt = json!({
                "vulnerability": {
                    "name": v.vuln_id,
                    "description": v.summary,
                },
                "timestamp": report.generated_at,
                "products": [{
                    "@id": product_id,
                    "identifiers": identifiers,
                }],
                "status": v.status.as_str(),
            });
            match v.status {
                VexStatus::NotAffected => {
                    stmt["justification"] = Value::String(
                        v.justification
                            .clone()
                            .unwrap_or_else(|| "vulnerable_code_not_in_execute_path".to_string()),
                    );
                    stmt["impact_statement"] = Value::String(v.impact_statement.clone());
                }
                VexStatus::Affected => {
                    stmt["action_statement"] = Value::String(format!(
                        "Upgrade {} from {} to {} or later.",
                        v.component, v.version, v.fixed_version
                    ));
                }
                VexStatus::UnderInvestigation => {
                    stmt["status_notes"] = Value::String(v.impact_statement.clone());
                }
            }
            stmt
        })
        .collect();

    json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": doc_id,
        "author": "bundletrace",
        "role": "static-analyzer",
        "timestamp": report.generated_at,
        "version": 1,
        "tooling": format!("{} {}", report.tool.name, report.tool.version),
        "statements": statements,
    })
}
