use bt_core::TOOL_VERSION;
use bt_diff::DiffReport;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn esc_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if (c as u32) < 0x20 && c != '\t' && c != '\n' && c != '\r' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn fp_hex(diff: &DiffReport, category: &str, key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(diff.before_target.as_bytes());
    hasher.update(b"|");
    hasher.update(diff.after_target.as_bytes());
    hasher.update(b"|");
    hasher.update(category.as_bytes());
    hasher.update(b"|");
    hasher.update(key.as_bytes());
    hex::encode(hasher.finalize())
}

fn sarif_result(
    diff: &DiffReport,
    rule_id: &str,
    level: &str,
    category: &str,
    msg: String,
    key: &str,
) -> Value {
    json!({
        "ruleId": rule_id,
        "level": level,
        "baselineState": "new",
        "message": { "text": msg },
        "partialFingerprints": {
            "primaryLocationLineHash": fp_hex(diff, category, key)
        },
        "properties": {
            "category": category
        }
    })
}

/// Emit OASIS SARIF 2.1.0 for a `bundletrace diff` report.
/// Resolved findings are tracked in `runs[0].properties.fixed_count` and omitted from open `results`.
pub fn emit_diff_sarif(diff: &DiffReport) -> Value {
    let mut results = Vec::new();
    for f in &diff.findings_new {
        results.push(sarif_result(
            diff,
            "BT-DIFF-FINDING",
            f.severity.sarif_level(),
            "finding",
            format!("[{}] {}: {}", f.rule_id, f.title, f.message),
            &format!("{}|{}|{}", f.rule_id, f.file, f.fingerprint),
        ));
    }
    for ac in &diff.auth_changes {
        if ac.scheme_downgrade {
            let k = format!("{}|{}", ac.method, ac.path_template);
            results.push(sarif_result(
                diff,
                "BT-DIFF-AUTH",
                "error",
                "auth_downgrade",
                format!(
                    "Auth downgrade on {} {} ({:?} -> {:?})",
                    ac.method, ac.path_template, ac.before_auth, ac.after_auth
                ),
                &k,
            ));
        }
    }
    for ir in &diff.ipc_regressions {
        let k = format!("{}|{}|{}", ir.channel, ir.file, ir.line);
        results.push(sarif_result(
            diff,
            "BT-DIFF-IPC",
            "error",
            "ipc_regression",
            format!(
                "IPC regression on '{}' ({}): {}:{}",
                ir.channel, ir.reason, ir.file, ir.line
            ),
            &k,
        ));
    }
    for wm in &diff.webmcp_changed {
        let k = format!("{}|{}|{}", wm.name, wm.before_sha256, wm.after_sha256);
        results.push(sarif_result(
            diff,
            "BT-DIFF-WEBMCP",
            "error",
            "webmcp_drift",
            format!(
                "WebMCP tool '{}' schema drifted ({} -> {})",
                wm.name, wm.before_sha256, wm.after_sha256
            ),
            &k,
        ));
    }
    for perm in &diff.permissions_added {
        results.push(sarif_result(
            diff,
            "BT-DIFF-PERM",
            "warning",
            "permission_added",
            format!("Permission added: {perm}"),
            perm,
        ));
    }
    for cr in &diff.crypto_regressions {
        results.push(sarif_result(
            diff,
            "BT-DIFF-CRYPTO",
            "warning",
            "crypto_regression",
            format!("Crypto regression: {cr}"),
            cr,
        ));
    }

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "bundletrace",
                    "version": TOOL_VERSION,
                    "informationUri": "https://github.com/h4-labs/bundletrace",
                    "rules": [
                        { "id": "BT-DIFF-FINDING", "name": "NewFinding", "shortDescription": { "text": "New security finding introduced in head bundle" }, "defaultConfiguration": { "level": "error" } },
                        { "id": "BT-DIFF-AUTH", "name": "AuthDowngrade", "shortDescription": { "text": "Endpoint authentication scheme downgraded" }, "defaultConfiguration": { "level": "error" } },
                        { "id": "BT-DIFF-IPC", "name": "IpcRegression", "shortDescription": { "text": "Electron IPC channel trust boundary regressed" }, "defaultConfiguration": { "level": "error" } },
                        { "id": "BT-DIFF-WEBMCP", "name": "WebMcpDrift", "shortDescription": { "text": "WebMCP tool description or schema digest changed" }, "defaultConfiguration": { "level": "error" } },
                        { "id": "BT-DIFF-PERM", "name": "PermissionAdded", "shortDescription": { "text": "New extension or manifest permission requested" }, "defaultConfiguration": { "level": "warning" } },
                        { "id": "BT-DIFF-CRYPTO", "name": "CryptoRegression", "shortDescription": { "text": "Cryptographic posture regressed" }, "defaultConfiguration": { "level": "warning" } }
                    ]
                }
            },
            "properties": {
                "schema": "bundletrace-diff/v1",
                "base": diff.before_target,
                "head": diff.after_target,
                "verdict": diff.verdict,
                "regression_score": diff.regression_score,
                "introduced_count": diff.introduced_count,
                "fixed_count": diff.fixed_count
            },
            "results": results
        }]
    })
}

/// Emit strict XML-escaped JUnit XML for a `bundletrace diff` report.
pub fn emit_diff_junit(diff: &DiffReport) -> String {
    let mut cases = Vec::new();
    let mut failures = 0usize;

    for f in &diff.findings_new {
        failures += 1;
        cases.push(format!(
            "    <testcase classname=\"bundletrace.diff.finding\" name=\"{} [{}]\"><failure type=\"finding\" message=\"{}\">{}</failure></testcase>\n",
            esc_xml(&f.rule_id),
            esc_xml(f.severity.as_str()),
            esc_xml(&f.title),
            esc_xml(&f.message)
        ));
    }
    for ac in &diff.auth_changes {
        if ac.scheme_downgrade {
            failures += 1;
            let msg = format!(
                "{} {} ({:?} -> {:?})",
                ac.method, ac.path_template, ac.before_auth, ac.after_auth
            );
            cases.push(format!(
                "    <testcase classname=\"bundletrace.diff.auth\" name=\"{} {}\"><failure type=\"auth_downgrade\" message=\"{}\">scheme_downgrade</failure></testcase>\n",
                esc_xml(&ac.method),
                esc_xml(&ac.path_template),
                esc_xml(&msg)
            ));
        }
    }
    for ir in &diff.ipc_regressions {
        failures += 1;
        cases.push(format!(
            "    <testcase classname=\"bundletrace.diff.ipc\" name=\"{}\"><failure type=\"ipc_regression\" message=\"{}\">{}:{}</failure></testcase>\n",
            esc_xml(&ir.channel),
            esc_xml(&ir.reason),
            esc_xml(&ir.file),
            ir.line
        ));
    }
    for wm in &diff.webmcp_changed {
        failures += 1;
        let msg = format!("{} -> {}", wm.before_sha256, wm.after_sha256);
        cases.push(format!(
            "    <testcase classname=\"bundletrace.diff.webmcp\" name=\"{}\"><failure type=\"webmcp_drift\" message=\"{}\">sha256_drift</failure></testcase>\n",
            esc_xml(&wm.name),
            esc_xml(&msg)
        ));
    }
    for perm in &diff.permissions_added {
        failures += 1;
        cases.push(format!(
            "    <testcase classname=\"bundletrace.diff.permission\" name=\"{}\"><failure type=\"permission_added\" message=\"Permission added\">{}</failure></testcase>\n",
            esc_xml(perm),
            esc_xml(perm)
        ));
    }
    for cr in &diff.crypto_regressions {
        failures += 1;
        cases.push(format!(
            "    <testcase classname=\"bundletrace.diff.crypto\" name=\"{}\"><failure type=\"crypto_regression\" message=\"{}\">crypto</failure></testcase>\n",
            esc_xml(cr),
            esc_xml(cr)
        ));
    }
    for f in &diff.findings_resolved {
        cases.push(format!(
            "    <testcase classname=\"bundletrace.diff.resolved\" name=\"{} [{}]\"/>\n",
            esc_xml(&f.rule_id),
            esc_xml(f.severity.as_str())
        ));
    }

    let tests = if cases.is_empty() { 1 } else { cases.len() };
    let mut out = String::with_capacity(1024);
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str(&format!(
        "<testsuites name=\"bundletrace-diff\" tests=\"{tests}\" failures=\"{failures}\" errors=\"0\" skipped=\"0\">\n"
    ));
    out.push_str(&format!(
        "  <testsuite name=\"bundletrace-diff-v{}\" tests=\"{tests}\" failures=\"{failures}\" errors=\"0\" skipped=\"0\">\n",
        esc_xml(TOOL_VERSION)
    ));
    out.push_str("    <properties>\n");
    out.push_str("      <property name=\"schema\" value=\"bundletrace-diff/v1\"/>\n");
    out.push_str(&format!(
        "      <property name=\"base\" value=\"{}\"/>\n",
        esc_xml(&diff.before_target)
    ));
    out.push_str(&format!(
        "      <property name=\"head\" value=\"{}\"/>\n",
        esc_xml(&diff.after_target)
    ));
    out.push_str(&format!(
        "      <property name=\"verdict\" value=\"{}\"/>\n",
        esc_xml(&diff.verdict)
    ));
    out.push_str(&format!(
        "      <property name=\"regression_score\" value=\"{}\"/>\n",
        diff.regression_score
    ));
    out.push_str(&format!(
        "      <property name=\"introduced_count\" value=\"{}\"/>\n",
        diff.introduced_count
    ));
    out.push_str(&format!(
        "      <property name=\"fixed_count\" value=\"{}\"/>\n",
        diff.fixed_count
    ));
    out.push_str("    </properties>\n");
    if cases.is_empty() {
        out.push_str("    <testcase classname=\"bundletrace.diff\" name=\"DIFF-CLEAN\"/>\n");
    } else {
        for c in cases {
            out.push_str(&c);
        }
    }
    out.push_str("  </testsuite>\n</testsuites>\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_core::{Confidence, Finding, Severity};
    use bt_diff::diff::WebMcpChange;
    use bt_diff::{EndpointAuthChange, IpcRegression};

    fn sample_diff() -> DiffReport {
        DiffReport {
            schema: "bundletrace-diff/v1".into(),
            verdict: "mixed".into(),
            regression_score: 450,
            introduced_count: 3,
            fixed_count: 1,
            before_target: "v1<1>.asar".into(),
            after_target: "v2<2>.asar".into(),
            endpoints_added: vec![],
            endpoints_removed: vec![],
            auth_changes: vec![EndpointAuthChange {
                method: "POST".into(),
                path_template: "/admin".into(),
                before_auth: vec!["bearer".into()],
                after_auth: vec![],
                scheme_downgrade: true,
            }],
            services_added: vec![],
            services_removed: vec![],
            ipc_added: vec![],
            ipc_removed: vec![],
            ipc_regressions: vec![IpcRegression {
                channel: "fs:write<script>".into(),
                reason: "dropped sender validation".into(),
                file: "main.js".into(),
                line: 12,
            }],
            webmcp_added: vec![],
            webmcp_removed: vec![],
            webmcp_changed: vec![WebMcpChange {
                name: "tool_a".into(),
                before_sha256: "aaa".into(),
                after_sha256: "bbb".into(),
            }],
            server_actions_added: vec![],
            server_actions_removed: vec![],
            crypto_regressions: vec![],
            components_added: vec![],
            components_removed: vec![],
            components_updated: vec![],
            permissions_added: vec!["tabs".into()],
            findings_new: vec![Finding {
                id: "f1".into(),
                rule_id: "BT-XSS-001".into(),
                severity: Severity::High,
                confidence: Confidence::High,
                category: "xss".into(),
                cwe: Some("CWE-79".into()),
                owasp_api: None,
                title: "DOM sink <script>&x".into(),
                message: "innerHTML assignment".into(),
                file: "app.js".into(),
                line: 5,
                col: 1,
                snippet: "el.innerHTML = x".into(),
                remediation: "Use textContent".into(),
                fingerprint: "fp1".into(),
                taint_chain: None,
            }],
            findings_resolved: vec![Finding {
                id: "f0".into(),
                rule_id: "BT-OLD-001".into(),
                severity: Severity::Low,
                confidence: Confidence::High,
                category: "misc".into(),
                cwe: None,
                owasp_api: None,
                title: "Old finding".into(),
                message: "fixed".into(),
                file: "old.js".into(),
                line: 1,
                col: 1,
                snippet: "".into(),
                remediation: "".into(),
                fingerprint: "fp0".into(),
                taint_chain: None,
            }],
        }
    }

    #[test]
    fn diff_sarif_and_junit_escape_xss_and_exclude_resolved_from_open_results() {
        let d = sample_diff();
        let s = emit_diff_sarif(&d);
        assert_eq!(s["version"], "2.1.0");
        let results = s["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 5);
        assert!(!s.to_string().contains("BT-OLD-001"));
        let fp = results[0]["partialFingerprints"]["primaryLocationLineHash"]
            .as_str()
            .unwrap();
        assert_eq!(fp.len(), 64);

        let ju = emit_diff_junit(&d);
        assert!(ju.contains("<testsuites name=\"bundletrace-diff\" tests=\"6\" failures=\"5\""));
        assert!(ju.contains("value=\"v1&lt;1&gt;.asar\""));
        assert!(ju.contains("&lt;script&gt;&amp;x"));
        assert!(!ju.contains("<script>"));
    }

    #[test]
    fn diff_junit_clean_report_emits_single_passing_case() {
        let mut d = sample_diff();
        d.findings_new.clear();
        d.findings_resolved.clear();
        d.auth_changes.clear();
        d.ipc_regressions.clear();
        d.webmcp_changed.clear();
        d.permissions_added.clear();
        let ju = emit_diff_junit(&d);
        assert!(ju.contains("tests=\"1\" failures=\"0\""));
        assert!(ju.contains("name=\"DIFF-CLEAN\""));
    }
}
