use bt_core::redact::sha256_hex;
use bt_core::util::offset_to_line_col;
use bt_core::{Confidence, Finding, Severity};
use std::collections::BTreeSet;

fn is_high_risk_hidden_char(ch: char) -> Option<&'static str> {
    let cp = ch as u32;
    match cp {
        0x202A..=0x202E | 0x2066..=0x2069 => Some("bidi-override"),
        0xE0000..=0xE007F => Some("tag-plane-smuggling"),
        _ => None,
    }
}

fn is_zero_width_char(ch: char) -> bool {
    matches!(ch as u32, 0x200B..=0x200F | 0x2060..=0x2064)
}

fn is_non_emoji_variation_selector(ch: char) -> bool {
    let cp = ch as u32;
    // Exclude U+FE0F (emoji presentation VS16) to avoid flagging standard emoji strings.
    matches!(cp, 0xFE00..=0xFE0E | 0xE0100..=0xE01EF)
}

/// Detect high-signal invisible Unicode attacks:
/// - Trojan Source bidi overrides/isolates (`U+202A..202E`, `U+2066..2069`)
/// - Unicode Tag Plane smuggling (`U+E0000..E007F`)
/// - GlassWorm-style non-emoji variation-selector runs (`>= 4`)
/// - Consecutive zero-width runs (`>= 3`) used for steganographic encoding
///
/// Never echoes raw invisible characters into output.
pub fn scan_hidden_unicode(text: &str, file: &str, max_findings: usize) -> Vec<Finding> {
    if text.is_ascii() {
        return Vec::new();
    }
    let mut findings = Vec::new();
    let mut seen_kinds = BTreeSet::new();
    let mut vs_start: Option<usize> = None;
    let mut vs_len = 0usize;
    let mut zw_start: Option<usize> = None;
    let mut zw_len = 0usize;
    let mut in_emoji_flag = false;
    let is_locale_data = file.contains("/locale-data/") || file.contains("intl-displaynames");

    let emit = |findings: &mut Vec<Finding>,
                seen: &mut BTreeSet<&'static str>,
                kind: &'static str,
                title: &str,
                sev: Severity,
                conf: Confidence,
                offset: usize,
                snippet: String,
                msg: String| {
        if findings.len() >= max_findings || !seen.insert(kind) {
            return;
        }
        let (line, col) = offset_to_line_col(text, offset);
        let fp = sha256_hex(format!("BT-SC-UNICODE-001|{file}|{kind}").as_bytes());
        findings.push(Finding {
            id: format!("BT-SC-UNICODE-001-{}", &fp[..10]),
            rule_id: "BT-SC-UNICODE-001".to_string(),
            title: title.to_string(),
            severity: sev,
            confidence: conf,
            category: "supply-chain".to_string(),
            cwe: Some("CWE-451".to_string()),
            owasp_api: None,
            file: file.to_string(),
            line,
            col,
            snippet,
            message: msg,
            remediation: "Inspect byte offsets with a hex viewer and reject invisible bidi/tag-plane/stego codepoint sequences in CI.".to_string(),
            taint_chain: None,
            fingerprint: fp,
        });
    };

    for (offset, ch) in text.char_indices() {
        let cp = ch as u32;
        if is_non_emoji_variation_selector(ch) {
            if vs_start.is_none() {
                vs_start = Some(offset);
            }
            vs_len += 1;
        } else if let Some(start) = vs_start.take() {
            if vs_len >= 4 {
                emit(
                    &mut findings,
                    &mut seen_kinds,
                    "vs-run",
                    "Suspicious non-emoji Unicode variation-selector run",
                    Severity::High,
                    Confidence::High,
                    start,
                    format!("variation-selector-run len={vs_len}"),
                    "Consecutive variation selectors can encode hidden loader payloads inside JS/TS source (GlassWorm technique).".to_string(),
                );
            }
            vs_len = 0;
        }

        if is_zero_width_char(ch) {
            if zw_start.is_none() {
                zw_start = Some(offset);
            }
            zw_len += 1;
        } else if let Some(start) = zw_start.take() {
            if zw_len >= 3 {
                emit(
                    &mut findings,
                    &mut seen_kinds,
                    "zw-run",
                    "Consecutive zero-width Unicode run in script",
                    Severity::Medium,
                    Confidence::High,
                    start,
                    format!("zero-width-run len={zw_len}"),
                    "Multiple consecutive zero-width characters may indicate hidden steganographic payloads.".to_string(),
                );
            }
            zw_len = 0;
        }

        // Standard RGI subdivision flag emoji sequences begin with U+1F3F4 and end with U+E007F.
        if cp == 0x1F3F4 {
            in_emoji_flag = true;
            continue;
        }
        if in_emoji_flag {
            if (0xE0020..=0xE007E).contains(&cp) {
                continue;
            }
            in_emoji_flag = false;
            if cp == 0xE007F {
                continue;
            }
        }

        if let Some(kind) = is_high_risk_hidden_char(ch) {
            let (sev, conf) = if kind == "bidi-override" && is_locale_data {
                (Severity::Low, Confidence::Heuristic)
            } else {
                (Severity::High, Confidence::High)
            };
            emit(
                &mut findings,
                &mut seen_kinds,
                kind,
                "Hidden bidirectional or tag-plane Unicode character in code",
                sev,
                conf,
                offset,
                format!("{kind} U+{cp:04X}"),
                format!("High-risk invisible Unicode control ({kind}, U+{cp:04X}) found in script content."),
            );
        }
    }

    if let Some(start) = vs_start {
        if vs_len >= 4 {
            emit(
                &mut findings,
                &mut seen_kinds,
                "vs-run",
                "Suspicious non-emoji Unicode variation-selector run",
                Severity::High,
                Confidence::High,
                start,
                format!("variation-selector-run len={vs_len}"),
                "Consecutive variation selectors detected at end of file.".to_string(),
            );
        }
    }
    if let Some(start) = zw_start {
        if zw_len >= 3 {
            emit(
                &mut findings,
                &mut seen_kinds,
                "zw-run",
                "Consecutive zero-width Unicode run in script",
                Severity::Medium,
                Confidence::High,
                start,
                format!("zero-width-run len={zw_len}"),
                "Multiple consecutive zero-width characters detected at end of file.".to_string(),
            );
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_rgi_flag_emoji_tags_and_downgrades_cldr_locale_bidi() {
        let england = "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}";
        assert!(scan_hidden_unicode(england, "emojis.ts", 10).is_empty());

        let smuggled = "const x = '\u{E0041}\u{E0042}\u{E0043}';";
        let f = scan_hidden_unicode(smuggled, "app.js", 10);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::High);

        let rtl = "const s = '\u{202E}abc';";
        let fl = scan_hidden_unicode(
            rtl,
            "node_modules/@formatjs/intl-displaynames/locale-data/ff-Adlm.js",
            10,
        );
        assert_eq!(fl.len(), 1);
        assert_eq!(fl[0].severity, Severity::Low);
        let fa = scan_hidden_unicode(rtl, "src/index.js", 10);
        assert_eq!(fa.len(), 1);
        assert_eq!(fa[0].severity, Severity::High);
    }
}
