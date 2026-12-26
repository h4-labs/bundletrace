use bt_core::redact::sha256_hex;
use bt_core::{Confidence, Finding, IpcBridge, IpcChannel, IpcDirection, Severity, SourceLocation};
use std::collections::{BTreeMap, BTreeSet};

const HIGH_RISK_SINKS: &[&str] = &[
    "shell.openExternal",
    "shell.openPath",
    "child_process",
    "exec(",
    "execSync(",
    "execFile(",
    "spawn(",
    "spawnSync(",
    "executeJavaScript(",
    "loadURL(",
    "eval(",
    "new Function(",
];

#[derive(Default)]
struct ChannelAgg {
    callers: Vec<SourceLocation>,
    handlers: Vec<SourceLocation>,
    has_sender_check: bool,
    has_validation_hint: bool,
    has_payload_arg: bool,
    sink_hints: BTreeSet<String>,
    taint_confirmed: bool,
}

/// Pair renderer IPC callers (`invoke`/`send`/`sendSync`) with main-process handlers
/// (`handle`/`on`) across all parsed modules and cross-reference `BT-TAINT-*` chains
/// originating from `ipc:<channel>(...)`.
pub fn build_ipc_bridges(
    channels: &[IpcChannel],
    findings: &[Finding],
) -> (Vec<IpcBridge>, Vec<Finding>) {
    let mut agg: BTreeMap<String, ChannelAgg> = BTreeMap::new();

    for ch in channels {
        if ch.direction == IpcDirection::Expose {
            continue;
        }
        let entry = agg.entry(ch.channel.clone()).or_default();
        let loc = SourceLocation {
            file: ch.file.clone(),
            line: ch.line,
            col: ch.col,
        };
        match ch.direction {
            IpcDirection::Invoke | IpcDirection::Send | IpcDirection::SendSync => {
                if !entry.callers.contains(&loc) && entry.callers.len() < 16 {
                    entry.callers.push(loc);
                }
            }
            IpcDirection::Handle | IpcDirection::On => {
                if !entry.handlers.contains(&loc) && entry.handlers.len() < 16 {
                    entry.handlers.push(loc);
                }
                entry.has_sender_check |= ch.has_sender_check;
                entry.has_validation_hint |= ch.has_validation_hint;
                entry.has_payload_arg |= ch.has_payload_arg;
                for s in &ch.sink_hints {
                    entry.sink_hints.insert(s.clone());
                }
            }
            IpcDirection::Expose => {}
        }
    }

    // Cross-link confirmed intra-procedural taint findings seeded from ipc:<channel>(...).
    for f in findings {
        if !f.rule_id.starts_with("BT-TAINT-") {
            continue;
        }
        let Some(chain) = &f.taint_chain else {
            continue;
        };
        let Some(origin) = chain.first() else {
            continue;
        };
        let Some(rest) = origin.strip_prefix("ipc:") else {
            continue;
        };
        let ch_name = rest.split('(').next().unwrap_or(rest);
        if let Some(entry) = agg.get_mut(ch_name) {
            entry.taint_confirmed = true;
            entry.sink_hints.insert(format!("taint:{}", f.rule_id));
        }
    }

    let mut bridges = Vec::new();
    let mut bridge_findings = Vec::new();

    for (channel, entry) in agg {
        let status = match (!entry.callers.is_empty(), !entry.handlers.is_empty()) {
            (true, true) => "paired",
            (false, true) => "orphan-handler",
            (true, false) => "dangling-caller",
            (false, false) => continue,
        };
        let sink_hints: Vec<String> = entry.sink_hints.into_iter().collect();

        let should_flag = (status == "paired" || entry.taint_confirmed)
            && !entry.has_sender_check
            && (entry.has_payload_arg || entry.taint_confirmed)
            && !sink_hints.is_empty();

        if should_flag {
            let primary = entry
                .handlers
                .first()
                .or_else(|| entry.callers.first())
                .cloned()
                .unwrap_or(SourceLocation {
                    file: "unknown".into(),
                    line: 1,
                    col: 1,
                });
            let high_risk = entry.taint_confirmed
                || sink_hints
                    .iter()
                    .any(|s| HIGH_RISK_SINKS.iter().any(|k| s.contains(k)));
            let sev = if high_risk {
                Severity::High
            } else {
                Severity::Medium
            };
            let conf = if entry.taint_confirmed {
                Confidence::High
            } else {
                Confidence::Heuristic
            };
            let fp = sha256_hex(format!("BT-IPC-003|{channel}|{}", primary.file).as_bytes());
            let caller_note = if entry.callers.is_empty() {
                "no static renderer caller matched (taint-confirmed handler)".to_string()
            } else {
                format!(
                    "{} renderer/preload caller(s) matched (first: {}:{})",
                    entry.callers.len(),
                    entry.callers[0].file,
                    entry.callers[0].line
                )
            };
            bridge_findings.push(Finding {
                id: format!("BT-IPC-003-{}", &fp[..10]),
                rule_id: "BT-IPC-003".to_string(),
                title: format!("Electron IPC bridge '{channel}' exposes privileged sink without sender check"),
                severity: sev,
                confidence: conf,
                category: "electron-ipc".to_string(),
                cwe: Some("CWE-94".to_string()),
                owasp_api: None,
                file: primary.file,
                line: primary.line,
                col: primary.col,
                snippet: format!("ipc:{channel} ({status}) -> [{}]", sink_hints.join(", ")),
                message: format!(
                    "IPC channel '{channel}' ({status}; {caller_note}) reaches [{}] without an explicit senderFrame/getURL origin check.",
                    sink_hints.join(", ")
                ),
                remediation: "Validate event.senderFrame.url against trusted origins and strictly validate IPC arguments before invoking privileged OS/navigation sinks.".to_string(),
                taint_chain: if entry.taint_confirmed {
                    Some(vec![format!("ipc:{channel}"), format!("sinks:{}", sink_hints.join(","))])
                } else {
                    None
                },
                fingerprint: fp,
            });
        }

        bridges.push(IpcBridge {
            channel,
            status: status.to_string(),
            callers: entry.callers,
            handlers: entry.handlers,
            has_sender_check: entry.has_sender_check,
            has_validation_hint: entry.has_validation_hint,
            sink_hints,
            taint_confirmed: entry.taint_confirmed,
        });
    }

    (bridges, bridge_findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_ch(
        channel: &str,
        direction: IpcDirection,
        file: &str,
        line: u32,
        has_sender_check: bool,
        has_payload_arg: bool,
        sink_hints: Vec<&str>,
    ) -> IpcChannel {
        IpcChannel {
            channel: channel.into(),
            direction,
            bridge_name: None,
            file: file.into(),
            line,
            col: 1,
            has_sender_check,
            has_validation_hint: false,
            has_payload_arg,
            sink_hints: sink_hints.into_iter().map(str::to_string).collect(),
            confidence: Confidence::High,
        }
    }

    #[test]
    fn pairs_renderer_caller_with_main_handler_and_flags_sink() {
        let channels = vec![
            mk_ch(
                "shell:open",
                IpcDirection::Invoke,
                "renderer.js",
                12,
                false,
                false,
                vec![],
            ),
            mk_ch(
                "shell:open",
                IpcDirection::Handle,
                "main.js",
                44,
                false,
                true,
                vec!["shell.openExternal"],
            ),
            mk_ch(
                "open:fixed",
                IpcDirection::Invoke,
                "renderer.js",
                15,
                false,
                false,
                vec![],
            ),
            mk_ch(
                "open:fixed",
                IpcDirection::Handle,
                "main.js",
                50,
                false,
                false,
                vec!["shell.openExternal"],
            ),
            mk_ch(
                "safe:open",
                IpcDirection::Invoke,
                "renderer.js",
                20,
                false,
                false,
                vec![],
            ),
            mk_ch(
                "safe:open",
                IpcDirection::Handle,
                "main.js",
                80,
                true,
                true,
                vec!["shell.openExternal"],
            ),
            mk_ch(
                "ping",
                IpcDirection::Invoke,
                "renderer.js",
                30,
                false,
                false,
                vec![],
            ),
            mk_ch(
                "ping",
                IpcDirection::Handle,
                "main.js",
                90,
                false,
                false,
                vec![],
            ),
            mk_ch(
                "orphan:cmd",
                IpcDirection::Handle,
                "main.js",
                120,
                false,
                true,
                vec![],
            ),
        ];
        let taint = vec![Finding {
            id: "t1".into(),
            rule_id: "BT-TAINT-SHELL-001".into(),
            title: "taint".into(),
            severity: Severity::High,
            confidence: Confidence::High,
            category: "taint".into(),
            cwe: None,
            owasp_api: None,
            file: "main.js".into(),
            line: 122,
            col: 1,
            snippet: "shell.openPath(p)".into(),
            message: "msg".into(),
            remediation: "rem".into(),
            taint_chain: Some(vec!["ipc:orphan:cmd(p)".into(), "shell.openPath".into()]),
            fingerprint: "fp-t1".into(),
        }];

        let (bridges, findings) = build_ipc_bridges(&channels, &taint);
        assert_eq!(bridges.len(), 5);
        assert!(bridges
            .iter()
            .any(|b| b.channel == "shell:open" && b.status == "paired"));
        assert!(bridges.iter().any(|b| b.channel == "orphan:cmd"
            && b.status == "orphan-handler"
            && b.taint_confirmed));

        assert_eq!(findings.len(), 2);
        assert!(findings.iter().any(|f| f.rule_id == "BT-IPC-003"
            && f.snippet.contains("shell:open")
            && f.severity == Severity::High));
        assert!(findings.iter().any(|f| f.rule_id == "BT-IPC-003"
            && f.snippet.contains("orphan:cmd")
            && f.confidence == Confidence::High));
    }
}
