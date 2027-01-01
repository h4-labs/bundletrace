use bt_core::{ScanReport, TOOL_VERSION};
use bt_diff::DiffReport;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn push_subject(subjects: &mut Vec<Value>, name: &str, digest: &str) {
    if is_hex64(digest) {
        subjects.push(json!({
            "name": name,
            "digest": { "sha256": digest }
        }));
    }
}

fn sha256_str_hex(s: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(s.as_bytes());
    hex::encode(hasher.finalize())
}

/// Emit an in-toto Statement v1 envelope (`https://in-toto.io/Statement/v1`) for a `ScanReport`.
pub fn emit_intoto_scan(report: &ScanReport) -> Value {
    let mut subjects = Vec::new();
    push_subject(&mut subjects, &report.target, &report.target_digest_sha256);
    if let Ok(canon) = serde_json::to_string(report) {
        push_subject(
            &mut subjects,
            &format!("bundletrace-scan/v1:{}", report.target),
            &sha256_str_hex(&canon),
        );
    }
    let findings: Vec<Value> = report
        .findings
        .iter()
        .take(128)
        .map(|f| {
            json!({
                "ruleId": f.rule_id,
                "severity": f.severity.as_str(),
                "confidence": format!("{:?}", f.confidence).to_ascii_lowercase(),
                "file": f.file,
                "line": f.line,
                "fingerprint": f.fingerprint,
            })
        })
        .collect();
    json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": subjects,
        "predicateType": "https://h4-labs.github.io/bundletrace/predicates/scan/v1",
        "predicate": {
            "producer": {
                "name": "bundletrace",
                "version": TOOL_VERSION,
            },
            "target": report.target,
            "artifactKind": report.artifact_kind.to_string(),
            "componentCount": report.components.len(),
            "endpointCount": report.endpoints.len(),
            "ipcChannelCount": report.ipc_channels.len(),
            "webmcpToolCount": report.webmcp_tools.len(),
            "serverActionCount": report.server_actions.len(),
            "cryptoAssetCount": report.crypto_assets.len(),
            "nativeBinaryCount": report.native_binaries.len(),
            "findingCount": report.findings.len(),
            "findings": findings,
        }
    })
}

/// Emit an in-toto Statement v1 envelope (`https://in-toto.io/Statement/v1`) for a `DiffReport`.
pub fn emit_intoto_diff(diff: &DiffReport) -> Value {
    let mut subjects = Vec::new();
    if let Ok(canon) = serde_json::to_string(diff) {
        push_subject(
            &mut subjects,
            &format!(
                "bundletrace-diff/v1:{}->{}",
                diff.before_target, diff.after_target
            ),
            &sha256_str_hex(&canon),
        );
    }
    let new_findings: Vec<Value> = diff
        .findings_new
        .iter()
        .take(128)
        .map(|f| {
            json!({
                "ruleId": f.rule_id,
                "severity": f.severity.as_str(),
                "file": f.file,
                "line": f.line,
                "fingerprint": f.fingerprint,
            })
        })
        .collect();
    json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": subjects,
        "predicateType": "https://h4-labs.github.io/bundletrace/predicates/diff/v1",
        "predicate": {
            "producer": {
                "name": "bundletrace",
                "version": TOOL_VERSION,
            },
            "base": diff.before_target,
            "head": diff.after_target,
            "verdict": diff.verdict,
            "regressionScore": diff.regression_score,
            "introducedCount": diff.introduced_count,
            "fixedCount": diff.fixed_count,
            "newFindings": new_findings,
            "permissionsAdded": diff.permissions_added,
            "cryptoRegressions": diff.crypto_regressions,
            "ipcRegressionsCount": diff.ipc_regressions.len(),
            "webmcpChangedCount": diff.webmcp_changed.len(),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_core::{ArtifactKind, ScanStats, ToolMeta};

    #[test]
    fn intoto_scan_and_diff_enforce_lowercase_hex64_subjects() {
        assert!(is_hex64(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        ));
        assert!(!is_hex64(
            "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef"
        ));
        assert!(!is_hex64("short"));

        let rep = ScanReport {
            schema_version: "1.0.0".into(),
            tool: ToolMeta::default(),
            generated_at: "2027-01-01T00:00:00Z".into(),
            target: "app.asar".into(),
            artifact_kind: ArtifactKind::ElectronAsar,
            target_digest_sha256: "INVALID-DIGEST".into(),
            components: vec![],
            endpoints: vec![],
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
        };
        let env = emit_intoto_scan(&rep);
        assert_eq!(env["_type"], "https://in-toto.io/Statement/v1");
        assert_eq!(
            env["predicateType"],
            "https://h4-labs.github.io/bundletrace/predicates/scan/v1"
        );
        let subs = env["subject"].as_array().unwrap();
        assert_eq!(subs.len(), 1);
        assert!(subs[0]["name"]
            .as_str()
            .unwrap()
            .starts_with("bundletrace-scan/v1:"));
        assert!(is_hex64(subs[0]["digest"]["sha256"].as_str().unwrap()));

        let diff = DiffReport {
            schema: "bundletrace-diff/v1".into(),
            verdict: "unchanged".into(),
            regression_score: 0,
            introduced_count: 0,
            fixed_count: 0,
            before_target: "a.asar".into(),
            after_target: "b.asar".into(),
            endpoints_added: vec![],
            endpoints_removed: vec![],
            auth_changes: vec![],
            services_added: vec![],
            services_removed: vec![],
            ipc_added: vec![],
            ipc_removed: vec![],
            ipc_regressions: vec![],
            webmcp_added: vec![],
            webmcp_removed: vec![],
            webmcp_changed: vec![],
            server_actions_added: vec![],
            server_actions_removed: vec![],
            crypto_regressions: vec![],
            components_added: vec![],
            components_removed: vec![],
            components_updated: vec![],
            permissions_added: vec![],
            findings_new: vec![],
            findings_resolved: vec![],
        };
        let denv = emit_intoto_diff(&diff);
        assert_eq!(denv["_type"], "https://in-toto.io/Statement/v1");
        assert_eq!(
            denv["predicateType"],
            "https://h4-labs.github.io/bundletrace/predicates/diff/v1"
        );
        assert!(is_hex64(
            denv["subject"][0]["digest"]["sha256"].as_str().unwrap()
        ));
    }
}
