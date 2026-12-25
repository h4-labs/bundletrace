use bt_core::redact::sha256_hex;
use bt_core::{ComponentRecord, Finding, Severity};
use std::collections::BTreeSet;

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
        cwe: Some("CWE-502".to_string()),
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

/// Offline deterministic check against verified high-impact JS/React/Next.js/supply-chain advisories.
/// Only fires when an exact version is available (manifests, lockfiles, or banners).
pub fn check_known_advisories(components: &[ComponentRecord]) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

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
                let f = cve_finding(
                    c,
                    "CVE-2025-55182",
                    fix,
                    "React Server Components insecure deserialization (React2Shell).",
                    Severity::Critical,
                );
                if seen.insert(f.fingerprint.clone()) {
                    out.push(f);
                }
            }
        }

        // CVE-2025-55182 / CVE-2025-66478 — Next.js 15.x and 16.x stable branches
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
                let f = cve_finding(
                    c,
                    "CVE-2025-66478",
                    fix,
                    "Next.js App Router bundles affected React Server Components Flight protocol (see CVE-2025-55182).",
                    Severity::Critical,
                );
                if seen.insert(f.fingerprint.clone()) {
                    out.push(f);
                }
            }
        }

        // CVE-2021-23337 — lodash < 4.17.21 command injection via template()
        if name == "lodash" && v < (4, 17, 21) {
            let f = cve_finding(
                c,
                "CVE-2021-23337",
                "4.17.21",
                "lodash template() command injection vulnerability.",
                Severity::High,
            );
            if seen.insert(f.fingerprint.clone()) {
                out.push(f);
            }
        }

        // CVE-2024-39338 — axios 1.3.2..1.7.3 SSRF via protocol-relative URLs
        if name == "axios" && ((1, 3, 2)..(1, 7, 4)).contains(&v) {
            let f = cve_finding(
                c,
                "CVE-2024-39338",
                "1.7.4",
                "axios SSRF when passing protocol-relative URLs with baseURL.",
                Severity::High,
            );
            if seen.insert(f.fingerprint.clone()) {
                out.push(f);
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_core::Confidence;

    fn comp(name: &str, ver: &str) -> ComponentRecord {
        ComponentRecord {
            name: name.into(),
            version: Some(ver.into()),
            purl: None,
            source: "lockfile".into(),
            license: None,
            file: "package-lock.json".into(),
            sha256: None,
            confidence: Confidence::High,
        }
    }

    #[test]
    fn flags_exact_cve_ranges_and_passes_patched_versions() {
        let comps = vec![
            comp("react-server-dom-webpack", "19.1.1"),
            comp("react-server-dom-webpack", "19.1.2"),
            comp("next", "15.5.6"),
            comp("next", "15.5.7"),
            comp("next", "14.2.15"),
            comp("lodash", "4.17.20"),
            comp("lodash", "4.17.21"),
            comp("axios", "1.7.3"),
            comp("axios", "1.7.4"),
        ];
        let hits = check_known_advisories(&comps);
        assert_eq!(hits.len(), 4);
        assert!(hits
            .iter()
            .any(|h| h.title.contains("CVE-2025-55182") && h.title.contains("19.1.1")));
        assert!(hits
            .iter()
            .any(|h| h.title.contains("CVE-2025-66478") && h.title.contains("15.5.6")));
        assert!(hits.iter().any(|h| h.title.contains("CVE-2021-23337")));
        assert!(hits.iter().any(|h| h.title.contains("CVE-2024-39338")));
    }
}
