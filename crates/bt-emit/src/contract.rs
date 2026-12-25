use bt_core::ScanReport;
use serde_json::{json, Map, Value};

fn slugify(s: &str) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    out.trim_matches('_').to_string()
}

/// Emit a deterministic read-only CLI/MCP tool-contract manifest describing all discovered interfaces.
/// Never emits executable credentials or active scraping code.
pub fn emit_cli_mcp_contract(report: &ScanReport) -> Value {
    let mut tools = Vec::new();

    for ep in &report.endpoints {
        let mut props = Map::new();
        for q in &ep.query_keys {
            props.insert(q.clone(), json!({"type": "string", "in": "query"}));
        }
        for b in &ep.body_keys {
            props.insert(b.clone(), json!({"in": "body"}));
        }
        let m = ep.method.to_ascii_uppercase();
        let read_only = matches!(m.as_str(), "GET" | "HEAD" | "OPTIONS");
        let destructive = m == "DELETE";
        tools.push(json!({
            "name": format!("http_{}_{}", m.to_ascii_lowercase(), slugify(&ep.path_template)),
            "kind": "http-endpoint",
            "method": m,
            "pathTemplate": ep.path_template,
            "host": ep.host,
            "authSchemes": ep.auth_schemes,
            "annotations": {
                "readOnlyHint": read_only,
                "destructiveHint": destructive
            },
            "inputSchema": {
                "type": "object",
                "properties": props
            },
            "sources": {
                "bundle": ep.seen_in_bundle,
                "har": ep.seen_in_har,
                "openapi": ep.seen_in_openapi
            }
        }));
    }

    for ipc in &report.ipc_channels {
        tools.push(json!({
            "name": format!("ipc_{}", slugify(&ipc.channel)),
            "kind": "electron-ipc",
            "channel": ipc.channel,
            "direction": ipc.direction,
            "bridge": ipc.bridge_name,
            "hasSenderCheck": ipc.has_sender_check,
            "hasValidationHint": ipc.has_validation_hint,
            "location": format!("{}:{}:{}", ipc.file, ipc.line, ipc.col)
        }));
    }

    for wm in &report.webmcp_tools {
        let mut props = Map::new();
        for k in &wm.input_schema_keys {
            props.insert(k.clone(), json!({}));
        }
        tools.push(json!({
            "name": wm.name,
            "kind": "webmcp-tool",
            "apiFlavor": wm.api_flavor,
            "description": wm.description_preview,
            "schemaSha256": wm.schema_sha256,
            "annotations": {
                "readOnlyHint": wm.has_read_only_hint,
                "destructiveHint": wm.has_destructive_hint,
                "requiresConfirmation": wm.has_confirmation_hint
            },
            "inputSchema": {
                "type": "object",
                "properties": props
            }
        }));
    }

    for sa in &report.server_actions {
        tools.push(json!({
            "name": format!("next_action_{}", slugify(sa.export_name.as_deref().unwrap_or(&sa.id))),
            "kind": "nextjs-server-action",
            "actionId": sa.id,
            "exportName": sa.export_name,
            "mechanism": sa.mechanism,
            "location": format!("{}:{}:{}", sa.file, sa.line, sa.col)
        }));
    }

    json!({
        "contractVersion": "bundletrace.contract.v1",
        "generatedAt": report.generated_at,
        "target": report.target,
        "artifactKind": report.artifact_kind,
        "targetDigestSha256": report.target_digest_sha256,
        "toolCount": tools.len(),
        "tools": tools
    })
}
