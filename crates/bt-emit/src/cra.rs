use bt_core::{ScanReport, Severity};

/// Emit a sober EU Cyber Resilience Act (Regulation (EU) 2024/2847) engineering evidence summary.
/// Maps static artifact scan outputs to SBOM/CBOM/vulnerability-handling readiness checkpoints
/// without claiming legal conformity or certification.
pub fn emit_cra_markdown(report: &ScanReport) -> String {
    let mut lines = Vec::new();
    lines.push(
        "# EU CRA Technical Readiness Evidence Snapshot (Regulation (EU) 2024/2847)".to_string(),
    );
    lines.push(String::new());
    lines.push(format!(
        "- **Artifact:** `{}` (`{}`)",
        report.target, report.artifact_kind
    ));
    lines.push(format!(
        "- **SHA-256 Digest:** `{}`",
        report.target_digest_sha256
    ));
    lines.push(format!(
        "- **Scanner:** `bundletrace {}` (`{}`), generated `{}`",
        report.tool.version, report.tool.engine, report.generated_at
    ));
    lines.push(format!(
        "- **Bundlers Detected:** {}",
        if report.bundlers.is_empty() {
            "none identified".to_string()
        } else {
            report
                .bundlers
                .iter()
                .map(|b| format!("`{b}`"))
                .collect::<Vec<_>>()
                .join(", ")
        }
    ));
    lines.push(String::new());

    // Component / SBOM coverage (Annex I, Part II §1)
    let total_comp = report.components.len();
    let versioned = report
        .components
        .iter()
        .filter(|c| c.version.is_some())
        .count();
    let manifest_n = report
        .components
        .iter()
        .filter(|c| c.source == "manifest" || c.source == "lockfile")
        .count();
    let banner_n = report
        .components
        .iter()
        .filter(|c| c.source == "banner" || c.source == "inlined-fingerprint")
        .count();
    let binary_n = report.native_binaries.len();
    let unsigned_bin = report
        .native_binaries
        .iter()
        .filter(|b| b.contains("sig=missing"))
        .count();

    let crit = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let high = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::High)
        .count();
    let cve_hits = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "BT-CVE-001")
        .count();
    let weak_crypto = report.crypto_assets.iter().filter(|c| c.is_weak).count();
    let crypto_findings = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "BT-CRYPTO-001")
        .count();
    let pqc_vuln = report
        .crypto_assets
        .iter()
        .filter(|c| c.pqc_status == "vulnerable")
        .count();
    let ai_hosts = report
        .external_services
        .iter()
        .filter(|s| s.category == "ai-provider")
        .count();
    let mcp_hosts = report
        .external_services
        .iter()
        .filter(|s| s.category == "mcp")
        .count();
    let ai_findings = report
        .findings
        .iter()
        .filter(|f| f.rule_id.starts_with("BT-AI-") || f.rule_id.starts_with("BT-WEBMCP-"))
        .count();
    let sec_by_default_hits = report
        .findings
        .iter()
        .filter(|f| {
            f.rule_id.starts_with("BT-ELECTRON-")
                || f.rule_id.starts_with("BT-TAINT-")
                || f.rule_id == "BT-HTML-CSP-001"
                || f.rule_id == "BT-SC-PLAINTEXT-001"
                || f.rule_id == "BT-SC-RAWIP-001"
                || f.rule_id == "BT-EXT-001"
        })
        .count();

    let status = |ok: bool| if ok { "PASS" } else { "REVIEW" };

    lines.push("## Readiness Checkpoints (Annex I Mapping)".to_string());
    lines.push(String::new());
    lines.push("| Checkpoint | Annex I Ref | Status | Observed Evidence |".to_string());
    lines.push("|---|---|---|---|".to_string());
    lines.push(format!(
        "| Software Bill of Materials (SBOM) coverage | Annex I, Part II (1) | {} | `{total_comp}` components (`{versioned}` versioned; `{manifest_n}` manifest/lockfile, `{banner_n}` banner/inlined). Attach `--format cyclonedx`. |",
        status(total_comp > 0)
    ));
    let vex_affected = report
        .vex_assessments
        .iter()
        .filter(|v| v.status == bt_core::VexStatus::Affected)
        .count();
    let vex_not_affected = report
        .vex_assessments
        .iter()
        .filter(|v| v.status == bt_core::VexStatus::NotAffected)
        .count();
    let vex_triage = report
        .vex_assessments
        .iter()
        .filter(|v| v.status == bt_core::VexStatus::UnderInvestigation)
        .count();

    lines.push(format!(
        "| Known exploitable vulnerabilities (curated offline check + VEX) | Annex I, Part I | {} | `{cve_hits}` offline matches (`BT-CVE-001`; VEX: `{vex_affected}` affected, `{vex_triage}` under_investigation, `{vex_not_affected}` not_affected). Attach `--format openvex` or `--osv-dir`. |",
        status(cve_hits == 0)
    ));
    lines.push(format!(
        "| Secure-by-default & attack-surface checks | Annex I, Part I | {} | `{crit}` critical / `{high}` high total findings; `{sec_by_default_hits}` isolation/taint/CSP/plaintext/activation signals. |",
        status(crit == 0 && high == 0)
    ));
    lines.push(format!(
        "| Cryptographic inventory (CBOM) | Annex I, Part I | {} | `{}` crypto assets (`{weak_crypto}` weak, `{pqc_vuln}` PQC-vulnerable; `{crypto_findings}` `BT-CRYPTO-001` findings). |",
        status(weak_crypto == 0 && crypto_findings == 0),
        report.crypto_assets.len()
    ));
    lines.push(format!(
        "| Native binary signature headers | Annex I, Part I | {} | `{binary_n}` native/WASM artifacts (`{unsigned_bin}` PE/Mach-O missing `WIN_CERTIFICATE`/`LC_CODE_SIGNATURE`). |",
        status(unsigned_bin == 0)
    ));
    lines.push(format!(
        "| External SaaS / AI / MCP data egress | Supporting inventory | {} | `{}` external hosts (`{ai_hosts}` `ai-provider`, `{mcp_hosts}` `mcp`); `{ai_findings}` AI/WebMCP findings. |",
        status(ai_findings == 0),
        report.external_services.len()
    ));
    lines.push(String::new());

    if !report.findings.is_empty() {
        lines.push("## Priority Findings Requiring Review (Top 25)".to_string());
        lines.push(String::new());
        lines.push("| Severity | Rule | Location | Title |".to_string());
        lines.push("|---|---|---|---|".to_string());
        for f in report.findings.iter().take(25) {
            lines.push(format!(
                "| `{}` | `{}` | `{}:{}` | {} |",
                f.severity.as_str().to_ascii_uppercase(),
                f.rule_id,
                f.file,
                f.line,
                f.title.replace('|', "\\|")
            ));
        }
        lines.push(String::new());
    }

    lines.push("## Recommended Companion Artifacts".to_string());
    lines.push(String::new());
    lines.push(format!(
        "- `bundletrace scan {} --format cyclonedx --tlp AMBER --out sbom-cbom.cdx.json`",
        report.target
    ));
    lines.push(format!(
        "- `bundletrace scan {} --format sarif --out results.sarif`",
        report.target
    ));
    lines.push(format!(
        "- `bundletrace audit-cve {} --fail-on critical`",
        report.target
    ));
    lines.push(String::new());
    lines.push("## Legal & Scope Disclaimer".to_string());
    lines.push(String::new());
    lines.push(
        "This report is an automated, offline static-analysis evidence snapshot produced for engineering triage ahead of EU Cyber Resilience Act (2027-12-11) obligations. It does not constitute legal certification, CE marking advice, or a complete conformity assessment. Native signature checks verify header presence only (not certificate chain trust or notarization), and the offline CVE check covers a curated subset rather than a live OSV/NVD feed."
            .to_string(),
    );
    lines.join("\n") + "\n"
}
