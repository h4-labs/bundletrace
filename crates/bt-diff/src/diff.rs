use bt_core::{Finding, ScanReport, Severity, WebMcpTool};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointAuthChange {
    pub method: String,
    pub path_template: String,
    pub before_auth: Vec<String>,
    pub after_auth: Vec<String>,
    pub scheme_downgrade: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcRegression {
    pub channel: String,
    pub reason: String,
    pub file: String,
    pub line: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentChange {
    pub name: String,
    pub before_version: Option<String>,
    pub after_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebMcpChange {
    pub name: String,
    pub before_sha256: String,
    pub after_sha256: String,
}

fn default_diff_schema() -> String {
    "bundletrace-diff/v1".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffReport {
    #[serde(default = "default_diff_schema")]
    pub schema: String,
    #[serde(default)]
    pub verdict: String,
    #[serde(default)]
    pub regression_score: u32,
    #[serde(default)]
    pub introduced_count: usize,
    #[serde(default)]
    pub fixed_count: usize,
    pub before_target: String,
    pub after_target: String,
    pub endpoints_added: Vec<String>,
    pub endpoints_removed: Vec<String>,
    pub auth_changes: Vec<EndpointAuthChange>,
    pub services_added: Vec<String>,
    pub services_removed: Vec<String>,
    pub ipc_added: Vec<String>,
    pub ipc_removed: Vec<String>,
    pub ipc_regressions: Vec<IpcRegression>,
    pub webmcp_added: Vec<String>,
    pub webmcp_removed: Vec<String>,
    pub webmcp_changed: Vec<WebMcpChange>,
    pub server_actions_added: Vec<String>,
    pub server_actions_removed: Vec<String>,
    pub crypto_regressions: Vec<String>,
    pub components_added: Vec<ComponentChange>,
    pub components_removed: Vec<ComponentChange>,
    pub components_updated: Vec<ComponentChange>,
    pub permissions_added: Vec<String>,
    pub findings_new: Vec<Finding>,
    pub findings_resolved: Vec<Finding>,
}

impl DiffReport {
    pub fn max_regression_severity(&self) -> Option<Severity> {
        let mut max = self.findings_new.iter().map(|f| f.severity).max();
        let bump = |cur: &mut Option<Severity>, s: Severity| {
            *cur = Some(match *cur {
                Some(prev) if prev > s => prev,
                _ => s,
            });
        };
        if self.auth_changes.iter().any(|c| c.scheme_downgrade) {
            bump(&mut max, Severity::High);
        }
        if !self.ipc_regressions.is_empty() || !self.webmcp_changed.is_empty() {
            bump(&mut max, Severity::High);
        }
        if !self.permissions_added.is_empty() {
            bump(&mut max, Severity::Medium);
        }
        if !self.crypto_regressions.is_empty() {
            bump(&mut max, Severity::Medium);
        }
        max
    }
}

/// Collapse Vite/esbuild/webpack 8+ char content-hash filename segments containing at least one digit
/// (e.g. `Main-D7GNXQIT.js` -> `Main-<hash>.js`, `index-ndvc2fs7.js` -> `index-<hash>.js`).
fn normalize_chunk_hash_path(path: &str) -> String {
    let Some((dir, fname)) = path
        .rsplit_once('/')
        .map(|(d, f)| (Some(d), f))
        .or(Some((None, path)))
    else {
        return path.to_string();
    };
    let lower = fname.to_ascii_lowercase();
    let ext_len = if lower.ends_with(".mjs") || lower.ends_with(".cjs") {
        4
    } else if lower.ends_with(".js") {
        3
    } else {
        return path.to_string();
    };
    let stem = &fname[..fname.len() - ext_len];
    let ext = &fname[fname.len() - ext_len..];
    if let Some((sep_idx, sep)) = stem
        .char_indices()
        .rev()
        .find(|(_, ch)| *ch == '-' || *ch == '.')
    {
        let tail = &stem[sep_idx + 1..];
        let upper = tail.bytes().filter(|b| b.is_ascii_uppercase()).count();
        let lower = tail.bytes().filter(|b| b.is_ascii_lowercase()).count();
        let has_digit = tail.bytes().any(|b| b.is_ascii_digit());
        let is_hash = (8..=16).contains(&tail.len())
            && tail.bytes().all(|b| b.is_ascii_alphanumeric())
            && (has_digit || (upper >= 2 && lower >= 2));
        if is_hash && sep_idx > 0 {
            let norm_file = format!("{}{sep}<hash>{ext}", &stem[..sep_idx]);
            return match dir {
                Some(d) => format!("{d}/{norm_file}"),
                None => norm_file,
            };
        }
    }
    path.to_string()
}

/// Line- and chunk-hash-independent key for finding drift so minified line shifts and rebuilt
/// hashed asset names do not create phantom churn. Multiset counts still catch added/removed hits.
fn finding_drift_key(f: &Finding) -> (String, String, String) {
    let norm_snip = f.snippet.split_whitespace().collect::<Vec<_>>().join(" ");
    (
        f.rule_id.clone(),
        normalize_chunk_hash_path(&f.file),
        norm_snip,
    )
}

fn multiset_diff<'a>(lhs: &'a [Finding], rhs: &'a [Finding]) -> Vec<Finding> {
    let mut rhs_counts: BTreeMap<(String, String, String), usize> = BTreeMap::new();
    for f in rhs {
        *rhs_counts.entry(finding_drift_key(f)).or_insert(0) += 1;
    }
    let mut out = Vec::new();
    for f in lhs {
        let key = finding_drift_key(f);
        if let Some(c) = rhs_counts.get_mut(&key) {
            if *c > 0 {
                *c -= 1;
                continue;
            }
        }
        out.push(f.clone());
    }
    out
}

pub fn diff_reports(before: &ScanReport, after: &ScanReport) -> DiffReport {
    let ep_key = |m: &str, p: &str| format!("{} {}", m.to_ascii_uppercase(), p);
    let before_eps: BTreeMap<String, _> = before
        .endpoints
        .iter()
        .map(|e| (ep_key(&e.method, &e.path_template), e))
        .collect();
    let after_eps: BTreeMap<String, _> = after
        .endpoints
        .iter()
        .map(|e| (ep_key(&e.method, &e.path_template), e))
        .collect();

    let endpoints_added: Vec<String> = after_eps
        .keys()
        .filter(|k| !before_eps.contains_key(*k))
        .cloned()
        .collect();
    let endpoints_removed: Vec<String> = before_eps
        .keys()
        .filter(|k| !after_eps.contains_key(*k))
        .cloned()
        .collect();

    let mut auth_changes = Vec::new();
    for (k, a) in &after_eps {
        if let Some(b) = before_eps.get(k) {
            let scheme_downgrade = matches!(
                (b.scheme.as_deref(), a.scheme.as_deref()),
                (Some("https"), Some("http")) | (Some("wss"), Some("ws"))
            );
            let lost_auth = !b.auth_schemes.is_empty()
                && b.auth_schemes.iter().any(|s| !a.auth_schemes.contains(s));
            if scheme_downgrade || lost_auth {
                auth_changes.push(EndpointAuthChange {
                    method: a.method.clone(),
                    path_template: a.path_template.clone(),
                    before_auth: b.auth_schemes.clone(),
                    after_auth: a.auth_schemes.clone(),
                    scheme_downgrade,
                });
            }
        }
    }

    let b_svc: BTreeSet<String> = before
        .external_services
        .iter()
        .map(|s| s.host.clone())
        .collect();
    let a_svc: BTreeSet<String> = after
        .external_services
        .iter()
        .map(|s| s.host.clone())
        .collect();
    let services_added: Vec<String> = a_svc.difference(&b_svc).cloned().collect();
    let services_removed: Vec<String> = b_svc.difference(&a_svc).cloned().collect();

    let ipc_id = |ch: &bt_core::IpcChannel| format!("{:?}:{}", ch.direction, ch.channel);
    let b_ipc: BTreeMap<String, _> = before.ipc_channels.iter().map(|c| (ipc_id(c), c)).collect();
    let a_ipc: BTreeMap<String, _> = after.ipc_channels.iter().map(|c| (ipc_id(c), c)).collect();
    let ipc_added: Vec<String> = a_ipc
        .keys()
        .filter(|k| !b_ipc.contains_key(*k))
        .cloned()
        .collect();
    let ipc_removed: Vec<String> = b_ipc
        .keys()
        .filter(|k| !a_ipc.contains_key(*k))
        .cloned()
        .collect();
    let mut ipc_regressions = Vec::new();
    for (k, a) in &a_ipc {
        if let Some(b) = b_ipc.get(k) {
            if b.has_sender_check && !a.has_sender_check {
                ipc_regressions.push(IpcRegression {
                    channel: a.channel.clone(),
                    reason: "sender frame/origin check removed".to_string(),
                    file: a.file.clone(),
                    line: a.line,
                });
            }
            if b.has_validation_hint && !a.has_validation_hint {
                ipc_regressions.push(IpcRegression {
                    channel: a.channel.clone(),
                    reason: "argument validation check removed".to_string(),
                    file: a.file.clone(),
                    line: a.line,
                });
            }
        }
    }

    let b_wm: BTreeMap<&str, &WebMcpTool> = before
        .webmcp_tools
        .iter()
        .map(|t| (t.name.as_str(), t))
        .collect();
    let a_wm: BTreeMap<&str, &WebMcpTool> = after
        .webmcp_tools
        .iter()
        .map(|t| (t.name.as_str(), t))
        .collect();
    let webmcp_added: Vec<String> = a_wm
        .keys()
        .filter(|k| !b_wm.contains_key(*k))
        .map(|s| (*s).to_string())
        .collect();
    let webmcp_removed: Vec<String> = b_wm
        .keys()
        .filter(|k| !a_wm.contains_key(*k))
        .map(|s| (*s).to_string())
        .collect();
    let mut webmcp_changed = Vec::new();
    for (k, a) in &a_wm {
        if let Some(b) = b_wm.get(k) {
            if b.schema_sha256 != a.schema_sha256 {
                webmcp_changed.push(WebMcpChange {
                    name: (*k).to_string(),
                    before_sha256: b.schema_sha256.clone(),
                    after_sha256: a.schema_sha256.clone(),
                });
            }
        }
    }

    let b_sa: BTreeSet<String> = before.server_actions.iter().map(|s| s.id.clone()).collect();
    let a_sa: BTreeSet<String> = after.server_actions.iter().map(|s| s.id.clone()).collect();
    let server_actions_added: Vec<String> = a_sa.difference(&b_sa).cloned().collect();
    let server_actions_removed: Vec<String> = b_sa.difference(&a_sa).cloned().collect();

    let b_weak_crypto: BTreeSet<String> = before
        .crypto_assets
        .iter()
        .filter(|c| c.is_weak)
        .map(|c| format!("{}@{}", c.algorithm, c.file))
        .collect();
    let crypto_regressions: Vec<String> = after
        .crypto_assets
        .iter()
        .filter(|c| c.is_weak)
        .map(|c| format!("{}@{}", c.algorithm, c.file))
        .filter(|k| !b_weak_crypto.contains(k))
        .collect();

    let b_comp: BTreeMap<&str, Option<&str>> = before
        .components
        .iter()
        .map(|c| (c.name.as_str(), c.version.as_deref()))
        .collect();
    let a_comp: BTreeMap<&str, Option<&str>> = after
        .components
        .iter()
        .map(|c| (c.name.as_str(), c.version.as_deref()))
        .collect();
    let mut components_added = Vec::new();
    let mut components_removed = Vec::new();
    let mut components_updated = Vec::new();
    for (name, av) in &a_comp {
        match b_comp.get(name) {
            None => components_added.push(ComponentChange {
                name: (*name).to_string(),
                before_version: None,
                after_version: av.map(str::to_string),
            }),
            Some(bv) if bv != av => components_updated.push(ComponentChange {
                name: (*name).to_string(),
                before_version: bv.map(str::to_string),
                after_version: av.map(str::to_string),
            }),
            _ => {}
        }
    }
    for (name, bv) in &b_comp {
        if !a_comp.contains_key(name) {
            components_removed.push(ComponentChange {
                name: (*name).to_string(),
                before_version: bv.map(str::to_string),
                after_version: None,
            });
        }
    }

    let b_perms: BTreeSet<String> = before
        .extension
        .as_ref()
        .map(|e| {
            e.permissions
                .iter()
                .chain(e.host_permissions.iter())
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let a_perms: BTreeSet<String> = after
        .extension
        .as_ref()
        .map(|e| {
            e.permissions
                .iter()
                .chain(e.host_permissions.iter())
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let permissions_added: Vec<String> = a_perms.difference(&b_perms).cloned().collect();

    let findings_new = multiset_diff(&after.findings, &before.findings);
    let findings_resolved = multiset_diff(&before.findings, &after.findings);

    let auth_downgrades = auth_changes.iter().filter(|c| c.scheme_downgrade).count();
    let introduced_count = findings_new.len()
        + auth_downgrades
        + ipc_regressions.len()
        + webmcp_changed.len()
        + crypto_regressions.len()
        + permissions_added.len();
    let fixed_count = findings_resolved.len();
    let mut raw_score: u32 = 0;
    for f in &findings_new {
        let w: u32 = match f.severity {
            Severity::Critical => 300,
            Severity::High => 200,
            Severity::Medium => 100,
            Severity::Low => 50,
            Severity::Info => 15,
        };
        raw_score = raw_score.saturating_add(w);
    }
    raw_score = raw_score.saturating_add((auth_downgrades as u32).saturating_mul(250));
    raw_score = raw_score.saturating_add((ipc_regressions.len() as u32).saturating_mul(200));
    raw_score = raw_score.saturating_add((webmcp_changed.len() as u32).saturating_mul(180));
    raw_score = raw_score.saturating_add((crypto_regressions.len() as u32).saturating_mul(150));
    raw_score = raw_score.saturating_add((permissions_added.len() as u32).saturating_mul(100));
    let regression_score = raw_score.min(1000);
    let verdict = if introduced_count == 0 && fixed_count == 0 {
        if findings_new.is_empty() && after.findings.is_empty() {
            "clear"
        } else {
            "unchanged"
        }
    } else if introduced_count == 0 {
        if after.findings.is_empty() {
            "remediated"
        } else {
            "improved"
        }
    } else if fixed_count == 0 {
        "regressed"
    } else {
        "mixed"
    }
    .to_string();

    DiffReport {
        schema: default_diff_schema(),
        verdict,
        regression_score,
        introduced_count,
        fixed_count,
        before_target: before.target.clone(),
        after_target: after.target.clone(),
        endpoints_added,
        endpoints_removed,
        auth_changes,
        services_added,
        services_removed,
        ipc_added,
        ipc_removed,
        ipc_regressions,
        webmcp_added,
        webmcp_removed,
        webmcp_changed,
        server_actions_added,
        server_actions_removed,
        crypto_regressions,
        components_added,
        components_removed,
        components_updated,
        permissions_added,
        findings_new,
        findings_resolved,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_core::{ArtifactKind, Confidence, ScanStats, ToolMeta};

    fn empty_report(target: &str, findings: Vec<Finding>) -> ScanReport {
        ScanReport {
            schema_version: "1.0.0".into(),
            tool: ToolMeta::default(),
            generated_at: "2026-12-25T00:00:00Z".into(),
            target: target.into(),
            artifact_kind: ArtifactKind::WebBundle,
            target_digest_sha256: "abc".into(),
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
            findings,
            vex_assessments: vec![],
            stats: ScanStats::default(),
            limitations: vec![],
        }
    }

    fn mk_finding(rule: &str, file: &str, line: u32, snippet: &str, fp: &str) -> Finding {
        Finding {
            id: format!("{rule}-{fp}"),
            rule_id: rule.into(),
            title: rule.into(),
            severity: Severity::High,
            confidence: Confidence::High,
            category: "crypto".into(),
            cwe: None,
            owasp_api: None,
            file: file.into(),
            line,
            col: 1,
            snippet: snippet.into(),
            message: String::new(),
            remediation: String::new(),
            taint_chain: None,
            fingerprint: fp.into(),
        }
    }

    #[test]
    fn multiset_diff_ignores_line_shifts_but_catches_count_changes() {
        let before = empty_report(
            "v1",
            vec![mk_finding("BT-CRYPTO-001", "dist/app.js", 815, "MD5", "a")],
        );
        let shifted = empty_report(
            "v2",
            vec![mk_finding("BT-CRYPTO-001", "dist/app.js", 920, "MD5", "b")],
        );
        let d1 = diff_reports(&before, &shifted);
        assert!(d1.findings_new.is_empty());
        assert!(d1.findings_resolved.is_empty());

        let added = empty_report(
            "v3",
            vec![
                mk_finding("BT-CRYPTO-001", "dist/app.js", 920, "MD5", "b"),
                mk_finding("BT-CRYPTO-001", "dist/app.js", 1040, "MD5", "c"),
            ],
        );
        let d2 = diff_reports(&before, &added);
        assert_eq!(d2.findings_new.len(), 1);
        assert!(d2.findings_resolved.is_empty());

        let h1 = empty_report(
            "v4",
            vec![mk_finding(
                "BT-POSTMSG-001",
                "extension/out/webview/assets/Main-DsHVbSzZ.js",
                1,
                "addEventListener('message', handler)",
                "x1",
            )],
        );
        let h2 = empty_report(
            "v5",
            vec![mk_finding(
                "BT-POSTMSG-001",
                "extension/out/webview/assets/Main-D7GNXQIT.js",
                1,
                "addEventListener('message', handler)",
                "x2",
            )],
        );
        let d3 = diff_reports(&h1, &h2);
        assert!(d3.findings_new.is_empty());
        assert!(d3.findings_resolved.is_empty());
        assert_eq!(
            normalize_chunk_hash_path("dist/settings-renderer.js"),
            "dist/settings-renderer.js"
        );
        assert_eq!(
            normalize_chunk_hash_path("dist/app-mainView.js"),
            "dist/app-mainView.js"
        );
        assert_eq!(d1.schema, "bundletrace-diff/v1");
        assert_eq!(d1.verdict, "unchanged");
        assert_eq!(d1.regression_score, 0);
        assert_eq!(d1.introduced_count, 0);
        assert_eq!(d1.fixed_count, 0);
        assert_eq!(d2.verdict, "regressed");
        assert_eq!(d2.introduced_count, 1);
        assert_eq!(d2.regression_score, 200);
        let d_rem = diff_reports(&before, &empty_report("clean", vec![]));
        assert_eq!(d_rem.verdict, "remediated");
        assert_eq!(d_rem.fixed_count, 1);
        assert_eq!(d_rem.regression_score, 0);
    }

    #[test]
    fn diff_score_clamps_and_surface_regressions_set_verdict() {
        let b = empty_report("v1", vec![]);
        let a = empty_report(
            "v2",
            vec![
                mk_finding("BT-1", "a.js", 1, "s1", "f1"),
                mk_finding("BT-2", "a.js", 2, "s2", "f2"),
                mk_finding("BT-3", "a.js", 3, "s3", "f3"),
                mk_finding("BT-4", "a.js", 4, "s4", "f4"),
                mk_finding("BT-5", "a.js", 5, "s5", "f5"),
            ],
        );
        let d = diff_reports(&b, &a);
        assert_eq!(d.schema, "bundletrace-diff/v1");
        assert_eq!(d.verdict, "regressed");
        assert_eq!(d.regression_score, 1000);
        assert_eq!(d.introduced_count, 5);
        // Backwards compatibility: legacy JSON omitting schema/verdict still parses.
        let mut legacy = serde_json::to_value(&d).unwrap();
        let obj = legacy.as_object_mut().unwrap();
        obj.remove("schema");
        obj.remove("verdict");
        obj.remove("regression_score");
        obj.remove("introduced_count");
        obj.remove("fixed_count");
        let parsed: DiffReport = serde_json::from_value(legacy).unwrap();
        assert_eq!(parsed.schema, "bundletrace-diff/v1");
        assert_eq!(parsed.regression_score, 0);
    }
}
