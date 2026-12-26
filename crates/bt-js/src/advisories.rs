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

/// Offline deterministic check against verified high-impact JS/React/Next.js/supply-chain advisories.
/// Only fires when an exact version is available (manifests, lockfiles, or banners).
pub fn check_known_advisories(components: &[ComponentRecord]) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push_unique = |f: Finding| {
        if seen.insert(f.fingerprint.clone()) {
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
                push_unique(cve_finding(
                    c,
                    "CVE-2025-55182",
                    "CWE-502",
                    fix,
                    "React Server Components insecure deserialization (React2Shell).",
                    Severity::Critical,
                ));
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
                push_unique(cve_finding(
                    c,
                    "CVE-2025-66478",
                    "CWE-502",
                    fix,
                    "Next.js App Router bundles affected React Server Components Flight protocol (see CVE-2025-55182).",
                    Severity::Critical,
                ));
            }
        }

        // CVE-2021-23337 — lodash < 4.17.21 command injection via template()
        if name == "lodash" && v < (4, 17, 21) {
            push_unique(cve_finding(
                c,
                "CVE-2021-23337",
                "CWE-94",
                "4.17.21",
                "lodash template() command injection vulnerability.",
                Severity::High,
            ));
        }

        // CVE-2024-39338 — axios 1.3.2..1.7.3 SSRF via protocol-relative URLs
        if name == "axios" && ((1, 3, 2)..(1, 7, 4)).contains(&v) {
            push_unique(cve_finding(
                c,
                "CVE-2024-39338",
                "CWE-918",
                "1.7.4",
                "axios SSRF when passing protocol-relative URLs with baseURL.",
                Severity::High,
            ));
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
                push_unique(cve_finding(
                    c,
                    "CVE-2025-27152",
                    "CWE-918",
                    fix,
                    "axios SSRF and potential credential leakage when absolute URLs override baseURL.",
                    Severity::High,
                ));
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
                push_unique(cve_finding(
                    c,
                    "CVE-2024-21538",
                    "CWE-1333",
                    fix,
                    "cross-spawn regular expression denial of service (ReDoS).",
                    Severity::High,
                ));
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
                push_unique(cve_finding(
                    c,
                    "CVE-2024-37890",
                    "CWE-400",
                    fix,
                    "ws DoS when handling a request with many HTTP headers.",
                    Severity::High,
                ));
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
                push_unique(cve_finding(
                    c,
                    "CVE-2024-45296",
                    "CWE-1333",
                    fix,
                    "path-to-regexp ReDoS via multiple route parameters.",
                    Severity::High,
                ));
            }
        }

        // CVE-2024-45590 — body-parser < 1.20.3 DoS with urlencoded enabled
        if name == "body-parser" && v < (1, 20, 3) {
            push_unique(cve_finding(
                c,
                "CVE-2024-45590",
                "CWE-400",
                "1.20.3",
                "body-parser DoS via crafted URL-encoded payload.",
                Severity::High,
            ));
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
            comp("axios", "1.8.1"),
            comp("axios", "1.8.2"),
            comp("axios", "0.29.0"),
            comp("axios", "0.30.0"),
            comp("cross-spawn", "7.0.4"),
            comp("cross-spawn", "7.0.5"),
            comp("ws", "8.17.0"),
            comp("ws", "8.17.1"),
            comp("path-to-regexp", "6.2.2"),
            comp("path-to-regexp", "6.3.0"),
            comp("body-parser", "1.20.2"),
            comp("body-parser", "1.20.3"),
        ];
        let hits = check_known_advisories(&comps);
        let titles: Vec<&str> = hits.iter().map(|h| h.title.as_str()).collect();
        assert_eq!(hits.len(), 11, "titles={titles:?}");
        assert!(hits
            .iter()
            .any(|h| h.title.contains("CVE-2025-55182") && h.cwe.as_deref() == Some("CWE-502")));
        assert!(hits
            .iter()
            .any(|h| h.title.contains("CVE-2025-66478") && h.title.contains("15.5.6")));
        assert!(hits
            .iter()
            .any(|h| h.title.contains("CVE-2021-23337") && h.cwe.as_deref() == Some("CWE-94")));
        assert!(hits
            .iter()
            .any(|h| h.title.contains("CVE-2024-39338") && h.cwe.as_deref() == Some("CWE-918")));
        assert!(hits
            .iter()
            .any(|h| h.title.contains("CVE-2025-27152") && h.title.contains("1.8.1")));
        assert!(hits
            .iter()
            .any(|h| h.title.contains("CVE-2025-27152") && h.title.contains("0.29.0")));
        assert!(hits
            .iter()
            .any(|h| h.title.contains("CVE-2024-21538") && h.cwe.as_deref() == Some("CWE-1333")));
        assert!(hits
            .iter()
            .any(|h| h.title.contains("CVE-2024-37890") && h.cwe.as_deref() == Some("CWE-400")));
        assert!(hits
            .iter()
            .any(|h| h.title.contains("CVE-2024-45296") && h.cwe.as_deref() == Some("CWE-1333")));
        assert!(hits
            .iter()
            .any(|h| h.title.contains("CVE-2024-45590") && h.cwe.as_deref() == Some("CWE-400")));
    }
}
