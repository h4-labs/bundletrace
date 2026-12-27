use bt_core::redact::sha256_hex;
use bt_core::{ComponentRecord, Finding, Severity, VexAssessment, VexStatus};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

fn parse_semver3(raw: &str) -> Option<(u32, u32, u32)> {
    let cleaned = raw
        .trim()
        .trim_start_matches(['v', '^', '~', '='])
        .split(['-', '+'])
        .next()?;
    let mut parts = cleaned.split('.');
    let maj = parts.next()?.parse::<u32>().ok()?;
    let min = parts.next()?.parse::<u32>().ok()?;
    let pat = parts.next()?.parse::<u32>().ok()?;
    Some((maj, min, pat))
}

fn cve_finding(
    comp: &ComponentRecord,
    cve: &str,
    cwe: &str,
    fixed: &str,
    summary: &str,
    sev: Severity,
) -> Finding {
    let ver = comp.version.as_deref().unwrap_or("unknown");
    let fp = sha256_hex(format!("BT-CVE-001|{cve}|{}|{ver}", comp.name).as_bytes());
    Finding {
        id: format!("BT-CVE-001-{}", &fp[..10]),
        rule_id: "BT-CVE-001".to_string(),
        title: format!("{cve}: {}@{ver} matches affected range", comp.name),
        severity: sev,
        confidence: comp.confidence,
        category: "known-cve".to_string(),
        cwe: Some(cwe.to_string()),
        owasp_api: None,
        file: comp.file.clone(),
        line: 1,
        col: 1,
        snippet: format!("{}@{ver} (fixed >= {fixed})", comp.name),
        message: format!("{summary} Source: {}.", comp.source),
        remediation: format!("Upgrade {} to {fixed} or later.", comp.name),
        taint_chain: None,
        fingerprint: fp,
    }
}

fn classify_vex(
    comp: &ComponentRecord,
    cve: &str,
    reachability_hints: &BTreeSet<String>,
    has_server_actions: bool,
    has_full_js_visibility: bool,
) -> (VexStatus, Option<String>, String) {
    let name = comp.name.as_str();
    match name {
        "lodash" if cve == "CVE-2021-23337" => {
            if reachability_hints.contains("call:lodash.template") {
                (
                    VexStatus::Affected,
                    None,
                    "Direct AST evidence of lodash template() invocation found in scanned bundle."
                        .to_string(),
                )
            } else if has_full_js_visibility
                && !reachability_hints.contains("import:lodash")
                && comp.source == "lockfile"
            {
                (
                    VexStatus::NotAffected,
                    Some("vulnerable_code_not_in_execute_path".to_string()),
                    "No lodash import or template() call observed across parsed JS modules (lockfile-only presence)."
                        .to_string(),
                )
            } else {
                (
                    VexStatus::UnderInvestigation,
                    None,
                    "lodash is present; static scan cannot rule out dynamic or aliased template() calls."
                        .to_string(),
                )
            }
        }
        "react-server-dom-webpack"
        | "react-server-dom-turbopack"
        | "react-server-dom-parcel"
        | "next"
            if matches!(cve, "CVE-2025-55182" | "CVE-2025-66478") =>
        {
            if has_server_actions {
                (
                    VexStatus::Affected,
                    None,
                    "React Server Actions / Flight references detected in scanned bundle."
                        .to_string(),
                )
            } else {
                (
                    VexStatus::UnderInvestigation,
                    None,
                    "Affected RSC/Next.js version detected; verify App Router / Flight endpoint exposure."
                        .to_string(),
                )
            }
        }
        _ => {
            if reachability_hints.contains(&format!("import:{name}")) {
                (
                    VexStatus::Affected,
                    None,
                    format!("Package '{name}' is explicitly imported in scanned JS modules."),
                )
            } else {
                (
                    VexStatus::UnderInvestigation,
                    None,
                    format!(
                        "Package '{name}' matches an affected version range; runtime reachability was not conclusively ruled out statically."
                    ),
                )
            }
        }
    }
}

/// Offline deterministic check against verified high-impact JS/React/Next.js/supply-chain advisories.
/// Only fires when an exact version is available (manifests, lockfiles, or banners).
pub fn check_known_advisories(components: &[ComponentRecord]) -> Vec<Finding> {
    assess_advisories_with_vex(components, &BTreeSet::new(), false, false).0
}

/// Evaluate curated offline advisories and produce conservative VEX reachability assessments.
pub fn assess_advisories_with_vex(
    components: &[ComponentRecord],
    reachability_hints: &BTreeSet<String>,
    has_server_actions: bool,
    has_full_js_visibility: bool,
) -> (Vec<Finding>, Vec<VexAssessment>) {
    let mut out = Vec::new();
    let mut vex_out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push_hit =
        |c: &ComponentRecord, cve: &str, cwe: &str, fixed: &str, summary: &str, sev: Severity| {
            let f = cve_finding(c, cve, cwe, fixed, summary, sev);
            if seen.insert(f.fingerprint.clone()) {
                let (status, justification, impact_statement) = classify_vex(
                    c,
                    cve,
                    reachability_hints,
                    has_server_actions,
                    has_full_js_visibility,
                );
                vex_out.push(VexAssessment {
                    vuln_id: cve.to_string(),
                    cwe: Some(cwe.to_string()),
                    component: c.name.clone(),
                    version: c.version.clone().unwrap_or_else(|| "unknown".to_string()),
                    purl: c.purl.clone(),
                    severity: sev,
                    status,
                    justification,
                    impact_statement,
                    fixed_version: fixed.to_string(),
                    source_file: c.file.clone(),
                    summary: summary.to_string(),
                });
                out.push(f);
            }
        };

    for c in components {
        let Some(ver_raw) = c.version.as_deref() else {
            continue;
        };
        let Some(v) = parse_semver3(ver_raw) else {
            continue;
        };
        let name = c.name.as_str();

        // CVE-2025-55182 (React2Shell — React Server Components Flight deserialization RCE, CVSS 10.0)
        if matches!(
            name,
            "react-server-dom-webpack" | "react-server-dom-turbopack" | "react-server-dom-parcel"
        ) {
            let fixed = match v {
                (19, 0, 0) => Some("19.0.1"),
                (19, 1, 0) | (19, 1, 1) => Some("19.1.2"),
                (19, 2, 0) => Some("19.2.1"),
                _ => None,
            };
            if let Some(fix) = fixed {
                push_hit(
                    c,
                    "CVE-2025-55182",
                    "CWE-502",
                    fix,
                    "React Server Components insecure deserialization (React2Shell).",
                    Severity::Critical,
                );
            }
        }

        // CVE-2025-66478 — Next.js 15.x and 16.x stable branches bundling affected RSC
        if name == "next" {
            let fixed = match v {
                (15, 0, p) if p <= 4 => Some("15.0.5"),
                (15, 1, p) if p <= 8 => Some("15.1.9"),
                (15, 2, p) if p <= 5 => Some("15.2.6"),
                (15, 3, p) if p <= 5 => Some("15.3.6"),
                (15, 4, p) if p <= 7 => Some("15.4.8"),
                (15, 5, p) if p <= 6 => Some("15.5.7"),
                (16, 0, p) if p <= 6 => Some("16.0.7"),
                _ => None,
            };
            if let Some(fix) = fixed {
                push_hit(
                    c,
                    "CVE-2025-66478",
                    "CWE-502",
                    fix,
                    "Next.js App Router bundles affected React Server Components Flight protocol (see CVE-2025-55182).",
                    Severity::Critical,
                );
            }
        }

        // CVE-2021-23337 — lodash < 4.17.21 command injection via template()
        if name == "lodash" && v < (4, 17, 21) {
            push_hit(
                c,
                "CVE-2021-23337",
                "CWE-94",
                "4.17.21",
                "lodash template() command injection vulnerability.",
                Severity::High,
            );
        }

        // CVE-2024-39338 — axios 1.3.2..1.7.3 SSRF via protocol-relative URLs
        if name == "axios" && ((1, 3, 2)..(1, 7, 4)).contains(&v) {
            push_hit(
                c,
                "CVE-2024-39338",
                "CWE-918",
                "1.7.4",
                "axios SSRF when passing protocol-relative URLs with baseURL.",
                Severity::High,
            );
        }

        // CVE-2025-27152 — axios < 0.30.0 or 1.0.0..1.8.1 SSRF/credential leak via absolute URLs
        if name == "axios" {
            let fixed = if v < (0, 30, 0) {
                Some("0.30.0")
            } else if ((1, 0, 0)..(1, 8, 2)).contains(&v) {
                Some("1.8.2")
            } else {
                None
            };
            if let Some(fix) = fixed {
                push_hit(
                    c,
                    "CVE-2025-27152",
                    "CWE-918",
                    fix,
                    "axios SSRF and potential credential leakage when absolute URLs override baseURL.",
                    Severity::High,
                );
            }
        }

        // CVE-2024-21538 — cross-spawn < 6.0.6 or 7.0.0..7.0.4 ReDoS
        if name == "cross-spawn" {
            let fixed = if v < (6, 0, 6) {
                Some("6.0.6")
            } else if ((7, 0, 0)..(7, 0, 5)).contains(&v) {
                Some("7.0.5")
            } else {
                None
            };
            if let Some(fix) = fixed {
                push_hit(
                    c,
                    "CVE-2024-21538",
                    "CWE-1333",
                    fix,
                    "cross-spawn regular expression denial of service (ReDoS).",
                    Severity::High,
                );
            }
        }

        // CVE-2024-37890 — ws DoS on excessive HTTP headers
        if name == "ws" {
            let fixed = if v < (5, 2, 4) {
                Some("5.2.4")
            } else if ((6, 0, 0)..(6, 2, 3)).contains(&v) {
                Some("6.2.3")
            } else if ((7, 0, 0)..(7, 5, 10)).contains(&v) {
                Some("7.5.10")
            } else if ((8, 0, 0)..(8, 17, 1)).contains(&v) {
                Some("8.17.1")
            } else {
                None
            };
            if let Some(fix) = fixed {
                push_hit(
                    c,
                    "CVE-2024-37890",
                    "CWE-400",
                    fix,
                    "ws DoS when handling a request with many HTTP headers.",
                    Severity::High,
                );
            }
        }

        // CVE-2024-45296 — path-to-regexp ReDoS (GHSA-9wv6-86v2-598j)
        if name == "path-to-regexp" {
            let fixed = if v < (0, 1, 10) {
                Some("0.1.10")
            } else if ((0, 2, 0)..(1, 9, 0)).contains(&v) {
                Some("1.9.0")
            } else if ((2, 0, 0)..(3, 3, 0)).contains(&v) {
                Some("3.3.0")
            } else if ((4, 0, 0)..(6, 3, 0)).contains(&v) {
                Some("6.3.0")
            } else if ((7, 0, 0)..(8, 0, 0)).contains(&v) {
                Some("8.0.0")
            } else {
                None
            };
            if let Some(fix) = fixed {
                push_hit(
                    c,
                    "CVE-2024-45296",
                    "CWE-1333",
                    fix,
                    "path-to-regexp ReDoS via multiple route parameters.",
                    Severity::High,
                );
            }
        }

        // CVE-2024-45590 — body-parser < 1.20.3 DoS with urlencoded enabled
        if name == "body-parser" && v < (1, 20, 3) {
            push_hit(
                c,
                "CVE-2024-45590",
                "CWE-400",
                "1.20.3",
                "body-parser DoS via crafted URL-encoded payload.",
                Severity::High,
            );
        }

        // CVE-2024-4068 — braces < 3.0.3 ReDoS via unbalanced braces
        if name == "braces" && v < (3, 0, 3) {
            push_hit(
                c,
                "CVE-2024-4068",
                "CWE-1333",
                "3.0.3",
                "braces excessive resource consumption (ReDoS) on unbalanced brace patterns.",
                Severity::High,
            );
        }

        // CVE-2024-28863 — tar < 6.2.1 DoS via deeply nested folders
        if name == "tar" && v < (6, 2, 1) {
            push_hit(
                c,
                "CVE-2024-28863",
                "CWE-400",
                "6.2.1",
                "node-tar DoS when parsing archives with deeply nested directories.",
                Severity::High,
            );
        }

        // CVE-2024-43796 — express < 4.20.0 XSS via response.redirect()
        if name == "express" && v < (4, 20, 0) {
            push_hit(
                c,
                "CVE-2024-43796",
                "CWE-79",
                "4.20.0",
                "express response.redirect() XSS with untrusted URLs.",
                Severity::Medium,
            );
        }

        // CVE-2024-43799 — send < 0.19.0 XSS when passing untrusted input to SendStream.redirect
        if name == "send" && v < (0, 19, 0) {
            push_hit(
                c,
                "CVE-2024-43799",
                "CWE-79",
                "0.19.0",
                "send redirect template injection / XSS on untrusted paths.",
                Severity::Medium,
            );
        }
    }

    (out, vex_out)
}

/// Load and match an offline directory of OSV JSON advisory records (ecosystem `npm`) with zero network access.
pub fn load_offline_osv_advisories(
    osv_dir: &Path,
    components: &[ComponentRecord],
    reachability_hints: &BTreeSet<String>,
    has_server_actions: bool,
    has_full_js_visibility: bool,
) -> (Vec<Finding>, Vec<VexAssessment>) {
    let Ok(rd) = fs::read_dir(osv_dir) else {
        return (Vec::new(), Vec::new());
    };
    let mut findings = Vec::new();
    let mut vex_out = Vec::new();
    let mut seen = BTreeSet::new();

    for entry in rd.flatten().take(5_000) {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(raw) = fs::read(&p) else {
            continue;
        };
        let Ok(doc) = serde_json::from_slice::<Value>(&raw) else {
            continue;
        };
        let Some(vuln_id) = doc.get("id").and_then(Value::as_str) else {
            continue;
        };
        let summary = doc
            .get("summary")
            .and_then(Value::as_str)
            .unwrap_or("Offline OSV advisory match.");
        let cwe = doc
            .get("database_specific")
            .and_then(|d| d.get("cwe_ids"))
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            .unwrap_or("CWE-1104");
        let sev = match doc
            .get("database_specific")
            .and_then(|d| d.get("severity"))
            .and_then(Value::as_str)
            .map(|s| s.to_ascii_uppercase())
            .as_deref()
        {
            Some("CRITICAL") => Severity::Critical,
            Some("HIGH") => Severity::High,
            Some("MODERATE" | "MEDIUM") => Severity::Medium,
            Some("LOW") => Severity::Low,
            _ => Severity::High,
        };
        let Some(affected) = doc.get("affected").and_then(Value::as_array) else {
            continue;
        };
        for aff in affected {
            let pkg = aff.get("package");
            let eco = pkg
                .and_then(|pk| pk.get("ecosystem"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if !eco.eq_ignore_ascii_case("npm") {
                continue;
            }
            let Some(pkg_name) = pkg.and_then(|pk| pk.get("name")).and_then(Value::as_str) else {
                continue;
            };
            let Some(ranges) = aff.get("ranges").and_then(Value::as_array) else {
                continue;
            };
            for r in ranges {
                if r.get("type").and_then(Value::as_str) != Some("SEMVER") {
                    continue;
                }
                let Some(events) = r.get("events").and_then(Value::as_array) else {
                    continue;
                };
                let mut intro: Option<(u32, u32, u32)> = None;
                let mut fixed_str: Option<String> = None;
                let mut fixed_ver: Option<(u32, u32, u32)> = None;
                for ev in events {
                    if let Some(iv) = ev.get("introduced").and_then(Value::as_str) {
                        intro = if iv == "0" {
                            Some((0, 0, 0))
                        } else {
                            parse_semver3(iv)
                        };
                    } else if let Some(fv) = ev.get("fixed").and_then(Value::as_str) {
                        fixed_str = Some(fv.to_string());
                        fixed_ver = parse_semver3(fv);
                    }
                }
                let Some(lo) = intro else { continue };
                for c in components {
                    if c.name != pkg_name {
                        continue;
                    }
                    let Some(ver_raw) = c.version.as_deref() else {
                        continue;
                    };
                    let Some(v) = parse_semver3(ver_raw) else {
                        continue;
                    };
                    let in_range = v >= lo && fixed_ver.map(|hi| v < hi).unwrap_or(true);
                    if !in_range {
                        continue;
                    }
                    let fix_disp = fixed_str.as_deref().unwrap_or("unpatched");
                    let f = cve_finding(c, vuln_id, cwe, fix_disp, summary, sev);
                    if seen.insert(f.fingerprint.clone()) {
                        let (status, justification, impact_statement) = classify_vex(
                            c,
                            vuln_id,
                            reachability_hints,
                            has_server_actions,
                            has_full_js_visibility,
                        );
                        vex_out.push(VexAssessment {
                            vuln_id: vuln_id.to_string(),
                            cwe: Some(cwe.to_string()),
                            component: c.name.clone(),
                            version: ver_raw.to_string(),
                            purl: c.purl.clone(),
                            severity: sev,
                            status,
                            justification,
                            impact_statement,
                            fixed_version: fix_disp.to_string(),
                            source_file: c.file.clone(),
                            summary: summary.to_string(),
                        });
                        findings.push(f);
                    }
                }
            }
        }
    }
    (findings, vex_out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_core::Confidence;

    fn comp(name: &str, ver: &str, source: &str) -> ComponentRecord {
        ComponentRecord {
            name: name.into(),
            version: Some(ver.into()),
            purl: Some(format!("pkg:npm/{name}@{ver}")),
            source: source.into(),
            license: None,
            file: "package-lock.json".into(),
            sha256: None,
            integrity: None,
            resolved: None,
            has_install_script: false,
            confidence: Confidence::High,
        }
    }

    #[test]
    fn flags_exact_cve_ranges_and_passes_patched_versions() {
        let comps = vec![
            comp("react-server-dom-webpack", "19.1.1", "lockfile"),
            comp("react-server-dom-webpack", "19.1.2", "lockfile"),
            comp("next", "15.5.6", "lockfile"),
            comp("next", "15.5.7", "lockfile"),
            comp("next", "14.2.15", "lockfile"),
            comp("lodash", "4.17.20", "lockfile"),
            comp("lodash", "4.17.21", "lockfile"),
            comp("axios", "1.7.3", "lockfile"),
            comp("axios", "1.8.1", "lockfile"),
            comp("axios", "1.8.2", "lockfile"),
            comp("axios", "0.29.0", "lockfile"),
            comp("axios", "0.30.0", "lockfile"),
            comp("cross-spawn", "7.0.4", "lockfile"),
            comp("cross-spawn", "7.0.5", "lockfile"),
            comp("ws", "8.17.0", "lockfile"),
            comp("ws", "8.17.1", "lockfile"),
            comp("path-to-regexp", "6.2.2", "lockfile"),
            comp("path-to-regexp", "6.3.0", "lockfile"),
            comp("body-parser", "1.20.2", "lockfile"),
            comp("body-parser", "1.20.3", "lockfile"),
            comp("braces", "3.0.2", "lockfile"),
            comp("braces", "3.0.3", "lockfile"),
            comp("tar", "6.2.0", "lockfile"),
            comp("tar", "6.2.1", "lockfile"),
            comp("express", "4.19.2", "lockfile"),
            comp("express", "4.20.0", "lockfile"),
            comp("send", "0.18.0", "lockfile"),
            comp("send", "0.19.0", "lockfile"),
        ];
        let (hits, vex) = assess_advisories_with_vex(&comps, &BTreeSet::new(), false, true);
        let titles: Vec<&str> = hits.iter().map(|h| h.title.as_str()).collect();
        assert_eq!(hits.len(), 15, "titles={titles:?}");
        assert_eq!(vex.len(), 15);
        let lodash_vex = vex.iter().find(|v| v.vuln_id == "CVE-2021-23337").unwrap();
        assert_eq!(lodash_vex.status, VexStatus::NotAffected);
        assert_eq!(
            lodash_vex.justification.as_deref(),
            Some("vulnerable_code_not_in_execute_path")
        );

        let mut hints = BTreeSet::new();
        hints.insert("call:lodash.template".to_string());
        let (_, vex2) = assess_advisories_with_vex(&comps, &hints, true, true);
        assert_eq!(
            vex2.iter()
                .find(|v| v.vuln_id == "CVE-2021-23337")
                .unwrap()
                .status,
            VexStatus::Affected
        );
        assert_eq!(
            vex2.iter()
                .find(|v| v.vuln_id == "CVE-2025-55182")
                .unwrap()
                .status,
            VexStatus::Affected
        );
    }

    #[test]
    fn loads_offline_osv_json_records() {
        let dir = std::env::temp_dir().join("bt_osv_unit_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let rec = serde_json::json!({
            "id": "GHSA-test-0001-0002",
            "summary": "Synthetic offline OSV test advisory",
            "database_specific": { "severity": "HIGH", "cwe_ids": ["CWE-94"] },
            "affected": [{
                "package": { "ecosystem": "npm", "name": "demo-vuln" },
                "ranges": [{
                    "type": "SEMVER",
                    "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.3"}]
                }]
            }]
        });
        fs::write(
            dir.join("GHSA-test.json"),
            serde_json::to_vec(&rec).unwrap(),
        )
        .unwrap();
        let comps = vec![
            comp("demo-vuln", "1.1.0", "lockfile"),
            comp("demo-vuln", "1.2.3", "lockfile"),
        ];
        let (hits, vex) = load_offline_osv_advisories(&dir, &comps, &BTreeSet::new(), false, false);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(hits.len(), 1);
        assert_eq!(vex.len(), 1);
        assert_eq!(vex[0].vuln_id, "GHSA-test-0001-0002");
    }
}
