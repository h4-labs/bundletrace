use bt_diff::DiffReport;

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

fn trunc_chars(s: &str, max_chars: usize) -> String {
    for (count, (idx, _)) in s.char_indices().enumerate() {
        if count == max_chars {
            let keep = max_chars.saturating_sub(2);
            let cut = s.char_indices().nth(keep).map(|(i, _)| i).unwrap_or(idx);
            return format!("{}..", &s[..cut]);
        }
    }
    s.to_string()
}

fn verdict_colors(verdict: &str) -> (&'static str, &'static str, &'static str) {
    match verdict {
        "regressed" | "mixed" => ("#ff7b72", "#2d1215", "#f85149"),
        "remediated" | "improved" => ("#3fb950", "#0f2417", "#238636"),
        "clear" => ("#58a6ff", "#102033", "#1f6feb"),
        _ => ("#8b949e", "#161b22", "#30363d"),
    }
}

fn push_lane(
    out: &mut String,
    y: usize,
    title: &str,
    items: &[String],
    fg: &str,
    bg: &str,
    bd: &str,
) -> usize {
    if items.is_empty() {
        return y;
    }
    let cap = 6usize;
    let shown = items.len().min(cap);
    let extra = usize::from(items.len() > cap) * 16;
    let h = 28 + shown * 16 + extra + 10;
    out.push_str(&format!(
        "<rect x=\"20\" y=\"{y}\" width=\"880\" height=\"{h}\" rx=\"6\" fill=\"{bg}\" stroke=\"{bd}\"/>"
    ));
    out.push_str(&format!(
        "<text x=\"32\" y=\"{}\" fill=\"{fg}\" font-size=\"11\" font-weight=\"700\" font-family=\"ui-monospace,monospace\">{} ({})</text>",
        y + 18,
        esc_xml(title),
        items.len()
    ));
    let mut ly = y + 34;
    for item in items.iter().take(cap) {
        out.push_str(&format!(
            "<text x=\"36\" y=\"{ly}\" fill=\"#e6edf3\" font-size=\"10.5\" font-family=\"ui-monospace,monospace\">{}</text>",
            esc_xml(&trunc_chars(item, 102))
        ));
        ly += 16;
    }
    if items.len() > cap {
        out.push_str(&format!(
            "<text x=\"36\" y=\"{ly}\" fill=\"#8b949e\" font-size=\"10\" font-family=\"ui-monospace,monospace\">... +{} more</text>",
            items.len() - cap
        ));
    }
    y + h + 10
}

/// Emit a standalone zero-script, XSS-escaped differential proof SVG (`bundletrace-diff/v1`).
pub fn emit_diff_svg(diff: &DiffReport) -> String {
    let auth_downgrades = diff
        .auth_changes
        .iter()
        .filter(|c| c.scheme_downgrade)
        .count();
    let mut reg_items = Vec::new();
    for c in diff.auth_changes.iter().filter(|c| c.scheme_downgrade) {
        reg_items.push(format!("[auth-downgrade] {} {}", c.method, c.path_template));
    }
    for ipc in &diff.ipc_regressions {
        reg_items.push(format!("[ipc] {}: {}", ipc.channel, ipc.reason));
    }
    for wm in &diff.webmcp_changed {
        reg_items.push(format!("[webmcp] schema drift: {}", wm.name));
    }
    for cr in &diff.crypto_regressions {
        reg_items.push(format!("[crypto] {cr}"));
    }
    for pm in &diff.permissions_added {
        reg_items.push(format!("[permission] +{pm}"));
    }
    for f in &diff.findings_new {
        reg_items.push(format!(
            "[{}] {} ({}:{}) — {}",
            f.severity.as_str(),
            f.rule_id,
            f.file,
            f.line,
            f.title
        ));
    }
    let fix_items: Vec<String> = diff
        .findings_resolved
        .iter()
        .map(|f| {
            format!(
                "[{}] {} ({}:{}) — {}",
                f.severity.as_str(),
                f.rule_id,
                f.file,
                f.line,
                f.title
            )
        })
        .collect();

    let mut lanes_h = 0usize;
    if !reg_items.is_empty() {
        let shown = reg_items.len().min(6);
        lanes_h += 28 + shown * 16 + usize::from(reg_items.len() > 6) * 16 + 20;
    }
    if !fix_items.is_empty() {
        let shown = fix_items.len().min(6);
        lanes_h += 28 + shown * 16 + usize::from(fix_items.len() > 6) * 16 + 20;
    }
    let svg_w = 920usize;
    let svg_h = 152 + lanes_h.max(36) + 28;
    let (v_fg, v_bg, v_bd) = verdict_colors(&diff.verdict);
    let score = diff.regression_score.min(1000);
    let bar_fill = (score as usize * (svg_w - 40)) / 1000;

    let mut out = String::with_capacity(4096);
    out.push_str(&format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {svg_w} {svg_h}\" width=\"{svg_w}\" height=\"{svg_h}\" role=\"img\" aria-label=\"bundletrace differential proof\" data-verdict=\"{}\" style=\"background:#0d1117;border:1px solid #30363d;border-radius:10px\">",
        esc_xml(&diff.verdict)
    ));
    out.push_str(&format!(
        "<text x=\"20\" y=\"29\" fill=\"#e6edf3\" font-size=\"14\" font-weight=\"700\" font-family=\"ui-monospace,monospace\">bundletrace-diff/v1 — {} -&gt; {}</text>",
        esc_xml(&trunc_chars(&diff.before_target, 32)),
        esc_xml(&trunc_chars(&diff.after_target, 32))
    ));
    out.push_str(&format!(
        "<text x=\"20\" y=\"48\" fill=\"#8b949e\" font-size=\"10.5\" font-family=\"ui-monospace,monospace\">+{} introduced | -{} fixed | auth_downgrade={} ipc_reg={} webmcp_drift={} crypto_reg={} perms+={}</text>",
        diff.introduced_count,
        diff.fixed_count,
        auth_downgrades,
        diff.ipc_regressions.len(),
        diff.webmcp_changed.len(),
        diff.crypto_regressions.len(),
        diff.permissions_added.len()
    ));
    let vx = svg_w - 160;
    out.push_str(&format!(
        "<rect x=\"{vx}\" y=\"14\" width=\"140\" height=\"38\" rx=\"8\" fill=\"{v_bg}\" stroke=\"{v_bd}\" stroke-width=\"1.6\"/>"
    ));
    out.push_str(&format!(
        "<text x=\"{}\" y=\"32\" fill=\"{v_fg}\" font-size=\"12\" font-weight=\"700\" text-anchor=\"middle\" font-family=\"ui-monospace,monospace\">{}</text>",
        vx + 70,
        esc_xml(&diff.verdict.to_ascii_uppercase())
    ));
    out.push_str(&format!(
        "<text x=\"{}\" y=\"45\" fill=\"#8b949e\" font-size=\"9\" text-anchor=\"middle\" font-family=\"ui-monospace,monospace\">score {score}/1000</text>",
        vx + 70
    ));
    out.push_str(&format!(
        "<rect x=\"20\" y=\"62\" width=\"{}\" height=\"8\" rx=\"4\" fill=\"#161b22\" stroke=\"#30363d\"/>",
        svg_w - 40
    ));
    if bar_fill > 0 {
        out.push_str(&format!(
            "<rect x=\"20\" y=\"62\" width=\"{bar_fill}\" height=\"8\" rx=\"4\" fill=\"{v_bd}\"/>"
        ));
    }

    let kpis = [
        (
            "ENDPOINTS",
            format!(
                "+{} / -{}",
                diff.endpoints_added.len(),
                diff.endpoints_removed.len()
            ),
            "#58a6ff",
        ),
        (
            "IPC REG",
            diff.ipc_regressions.len().to_string(),
            if diff.ipc_regressions.is_empty() {
                "#3fb950"
            } else {
                "#ff7b72"
            },
        ),
        (
            "WEBMCP DRIFT",
            diff.webmcp_changed.len().to_string(),
            if diff.webmcp_changed.is_empty() {
                "#3fb950"
            } else {
                "#ff7b72"
            },
        ),
        (
            "CRYPTO / PERM",
            format!(
                "{} / {}",
                diff.crypto_regressions.len(),
                diff.permissions_added.len()
            ),
            if diff.crypto_regressions.is_empty() && diff.permissions_added.is_empty() {
                "#3fb950"
            } else {
                "#d29922"
            },
        ),
        (
            "FINDINGS",
            format!(
                "+{} / -{}",
                diff.findings_new.len(),
                diff.findings_resolved.len()
            ),
            if diff.findings_new.is_empty() {
                "#3fb950"
            } else {
                "#ff7b72"
            },
        ),
    ];
    let kw = (svg_w - 40 - 4 * 10) / 5;
    for (idx, (lbl, val, col)) in kpis.iter().enumerate() {
        let kx = 20 + idx * (kw + 10);
        out.push_str(&format!(
            "<rect x=\"{kx}\" y=\"80\" width=\"{kw}\" height=\"50\" rx=\"6\" fill=\"#161b22\" stroke=\"#30363d\"/>"
        ));
        out.push_str(&format!(
            "<text x=\"{}\" y=\"98\" fill=\"#8b949e\" font-size=\"9.5\" font-family=\"ui-monospace,monospace\">{}</text>",
            kx + 10,
            esc_xml(lbl)
        ));
        out.push_str(&format!(
            "<text x=\"{}\" y=\"119\" fill=\"{col}\" font-size=\"15\" font-weight=\"700\" font-family=\"ui-monospace,monospace\">{}</text>",
            kx + 10,
            esc_xml(val)
        ));
    }

    let mut y = 144usize;
    y = push_lane(
        &mut out,
        y,
        "INTRODUCED / REGRESSIONS",
        &reg_items,
        "#ff7b72",
        "#2d1215",
        "#f85149",
    );
    y = push_lane(
        &mut out,
        y,
        "RESOLVED / REMEDIATED",
        &fix_items,
        "#3fb950",
        "#0f2417",
        "#238636",
    );
    if reg_items.is_empty() && fix_items.is_empty() {
        out.push_str(&format!(
            "<text x=\"20\" y=\"{}\" fill=\"#8b949e\" font-size=\"11\" font-family=\"ui-monospace,monospace\">No surface regressions or finding deltas detected.</text>",
            y + 18
        ));
    }
    out.push_str(&format!(
        "<text x=\"20\" y=\"{}\" fill=\"#6e7681\" font-size=\"9.5\" font-family=\"ui-monospace,monospace\">Generated offline by bundletrace v{} (zero-script XSS-escaped SVG)</text>",
        svg_h - 12,
        bt_core::TOOL_VERSION
    ));
    out.push_str("</svg>");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_core::{Confidence, Finding, Severity};
    use bt_diff::IpcRegression;

    #[test]
    fn diff_svg_escapes_xss_and_sets_verdict() {
        let d = DiffReport {
            schema: "bundletrace-diff/v1".into(),
            verdict: "regressed".into(),
            regression_score: 400,
            introduced_count: 2,
            fixed_count: 0,
            before_target: "app-<script>1</script>.asar".into(),
            after_target: "app-v2.asar".into(),
            endpoints_added: vec![],
            endpoints_removed: vec![],
            auth_changes: vec![],
            services_added: vec![],
            services_removed: vec![],
            ipc_added: vec![],
            ipc_removed: vec![],
            ipc_regressions: vec![IpcRegression {
                channel: "exec<img onerror=1>".into(),
                reason: "unvalidated".into(),
                file: "main.js".into(),
                line: 10,
            }],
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
            findings_new: vec![Finding {
                id: "f1".into(),
                rule_id: "BT-IPC-003".into(),
                title: "</script><script>alert(1)</script>".into(),
                severity: Severity::High,
                confidence: Confidence::High,
                category: "ipc".into(),
                cwe: None,
                owasp_api: None,
                file: "main.js".into(),
                line: 10,
                col: 1,
                snippet: String::new(),
                message: String::new(),
                remediation: String::new(),
                taint_chain: None,
                fingerprint: "fp1".into(),
            }],
            findings_resolved: vec![],
        };
        let svg = emit_diff_svg(&d);
        assert!(svg.contains("data-verdict=\"regressed\""));
        assert!(svg.contains("score 400/1000"));
        assert!(svg.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!svg.to_ascii_lowercase().contains("<script"));
    }
}
