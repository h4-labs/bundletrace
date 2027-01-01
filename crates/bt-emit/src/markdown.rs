use bt_core::{ScanReport, Severity};
use bt_diff::DiffReport;

pub fn emit_markdown(report: &ScanReport) -> String {
    let counts = report.severity_counts();
    let mut out = String::new();
    out.push_str(&format!("# bundletrace report — `{}`\n\n", report.target));
    out.push_str(&format!(
        "- **Artifact kind:** `{}`\n- **SHA-256:** `{}`\n- **Files scanned:** `{}` (`{}` JS parsed, `{}` parse errors, `{}` HAR entries)\n- **Findings:** `critical={}` · `high={}` · `medium={}` · `low={}` · `info={}`\n- **Inventory:** `{}` components · `{}` endpoints · `{}` external services · `{}` IPC channels · `{}` WebMCP tools · `{}` Server Actions · `{}` crypto assets\n- **Duration:** `{} ms`\n\n",
        report.artifact_kind,
        report.target_digest_sha256,
        report.stats.files_scanned,
        report.stats.js_files_parsed,
        report.stats.parse_errors,
        report.stats.har_entries_parsed,
        counts[Severity::Critical as usize],
        counts[Severity::High as usize],
        counts[Severity::Medium as usize],
        counts[Severity::Low as usize],
        counts[Severity::Info as usize],
        report.components.len(),
        report.endpoints.len(),
        report.external_services.len(),
        report.ipc_channels.len(),
        report.webmcp_tools.len(),
        report.server_actions.len(),
        report.crypto_assets.len(),
        report.stats.duration_ms,
    ));

    if !report.findings.is_empty() {
        out.push_str("## Findings\n\n| Severity | Rule | Location | Title | Confidence |\n|---|---|---|---|---|\n");
        for f in report.findings.iter().take(100) {
            out.push_str(&format!(
                "| `{}` | `{}` | `{}:{}` | {} | `{:?}` |\n",
                f.severity.as_str().to_ascii_uppercase(),
                f.rule_id,
                f.file.replace('|', "\\|"),
                f.line,
                f.title.replace('|', "\\|"),
                f.confidence
            ));
        }
        out.push('\n');
    }

    if !report.endpoints.is_empty() {
        out.push_str(
            "## Endpoints\n\n| Method | Path | Host | Sources | Auth |\n|---|---|---|---|---|\n",
        );
        for ep in report.endpoints.iter().take(100) {
            out.push_str(&format!(
                "| `{}` | `{}` | `{}` | `{:?}` | `{}` |\n",
                ep.method,
                ep.path_template,
                ep.host.as_deref().unwrap_or("-"),
                ep.sources,
                if ep.auth_schemes.is_empty() {
                    "-".into()
                } else {
                    ep.auth_schemes.join(",")
                }
            ));
        }
        out.push('\n');
    }

    if let Some(ref eb) = report.electron_binary {
        out.push_str("## Electron Binary Audit (Layer 1)\n\n");
        out.push_str(&format!(
            "- **Fuses:** `{}` (grade `{}` · Electron `{}` · `CVE-2026-70597={}` · slices `{}`)\n",
            eb.fuses.binary_path,
            eb.fuses.grade,
            eb.fuses.electron_version.as_deref().unwrap_or("unknown"),
            if eb.fuses.vulnerable_cve_2026_70597 {
                "vulnerable"
            } else {
                "ok"
            },
            eb.fuses.slice_count
        ));
        out.push_str(&format!(
            "- **Signing:** `{}` (`{}` · signed `{}` · adhoc `{}` · hardened_runtime `{}` · team `{}`)\n",
            eb.signing.binary_path,
            eb.signing.format,
            eb.signing.signed,
            eb.signing.adhoc,
            eb.signing.hardened_runtime,
            eb.signing.team_id.as_deref().unwrap_or("-")
        ));
        if !eb.signing.injection_entitlements.is_empty() {
            out.push_str(&format!(
                "- **Injection entitlements:** `{}`\n",
                eb.signing.injection_entitlements.join("`, `")
            ));
        }
        out.push('\n');
    }

    if !report.ipc_bridges.is_empty() {
        out.push_str("## Electron IPC Bridges (Cross-File Pairing)\n\n| Channel | Status | Callers | Handlers | Sender Check | Sink Hints |\n|---|---|---:|---:|---|---|\n");
        for b in report.ipc_bridges.iter().take(100) {
            out.push_str(&format!(
                "| `{}` | `{}` | `{}` | `{}` | `{}` | `{}` |\n",
                b.channel.replace('|', "\\|"),
                b.status,
                b.callers.len(),
                b.handlers.len(),
                if b.has_sender_check { "yes" } else { "no" },
                if b.sink_hints.is_empty() {
                    "-".into()
                } else {
                    b.sink_hints.join(", ")
                }
            ));
        }
        out.push('\n');
    }

    if !report.limitations.is_empty() {
        out.push_str("## Limitations\n\n");
        for l in &report.limitations {
            out.push_str(&format!("- {l}\n"));
        }
    }
    out
}

pub fn emit_diff_markdown(diff: &DiffReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# bundletrace diff — `{}` -> `{}`\n\n",
        diff.before_target, diff.after_target
    ));
    out.push_str(&format!(
        "- **Verdict:** `{}` | **Regression score:** `{}/1000` | **Introduced:** `{}` | **Fixed:** `{}`\n",
        diff.verdict, diff.regression_score, diff.introduced_count, diff.fixed_count
    ));
    out.push_str(&format!(
        "- Endpoints: `+{}` / `-{}` (`{}` auth/scheme downgrades)\n",
        diff.endpoints_added.len(),
        diff.endpoints_removed.len(),
        diff.auth_changes.len()
    ));
    out.push_str(&format!(
        "- External services: `+{}` / `-{}`\n",
        diff.services_added.len(),
        diff.services_removed.len()
    ));
    out.push_str(&format!(
        "- IPC channels: `+{}` / `-{}` (`{}` regressions)\n",
        diff.ipc_added.len(),
        diff.ipc_removed.len(),
        diff.ipc_regressions.len()
    ));
    out.push_str(&format!(
        "- WebMCP tools: `+{}` / `-{}` (`{}` schema changes)\n",
        diff.webmcp_added.len(),
        diff.webmcp_removed.len(),
        diff.webmcp_changed.len()
    ));
    out.push_str(&format!(
        "- Next.js Server Actions: `+{}` / `-{}`\n",
        diff.server_actions_added.len(),
        diff.server_actions_removed.len()
    ));
    out.push_str(&format!(
        "- Components: `+{}` / `-{}` / `~{}`\n",
        diff.components_added.len(),
        diff.components_removed.len(),
        diff.components_updated.len()
    ));
    out.push_str(&format!(
        "- Weak crypto regressions: `{}` · Extension perms added: `{}`\n",
        diff.crypto_regressions.len(),
        diff.permissions_added.len()
    ));
    out.push_str(&format!(
        "- Findings: `+{}` new / `-{}` resolved\n\n",
        diff.findings_new.len(),
        diff.findings_resolved.len()
    ));
    if !diff.findings_new.is_empty() {
        out.push_str("## New Findings\n\n");
        for f in diff.findings_new.iter().take(50) {
            out.push_str(&format!(
                "- `[{}]` `{}` `{}:{}` — {}\n",
                f.severity.as_str().to_ascii_uppercase(),
                f.rule_id,
                f.file,
                f.line,
                f.title
            ));
        }
    }
    out
}
