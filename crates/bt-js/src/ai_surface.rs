use bt_core::redact::sha256_hex;
use bt_core::util::offset_to_line_col;
use bt_core::{Confidence, Finding, Severity};

/// Inspect a JS/TS file for embedded AI/LLM SDK wiring, MCP transports, and risky browser LLM flags.
pub fn scan_ai_and_mcp_surface(src: &str, file: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    if let Some(pos) = src.find("dangerouslyAllowBrowser") {
        let slice_end = (pos + 40).min(src.len());
        let mut end = slice_end;
        while end < src.len() && !src.is_char_boundary(end) {
            end += 1;
        }
        let ctx = src.get(pos..end).unwrap_or("");
        if ctx.contains("true") || ctx.contains("!0") {
            let (line, col) = offset_to_line_col(src, pos);
            let fp = sha256_hex(format!("BT-AI-002|{file}|{line}").as_bytes());
            findings.push(Finding {
                id: format!("BT-AI-002-{}", &fp[..10]),
                rule_id: "BT-AI-002".to_string(),
                title: "LLM SDK enables dangerouslyAllowBrowser in client bundle".to_string(),
                severity: Severity::Medium,
                confidence: Confidence::High,
                category: "ai-security".to_string(),
                cwe: Some("CWE-798".to_string()),
                owasp_api: Some("API2:2023".to_string()),
                file: file.to_string(),
                line,
                col,
                snippet: "dangerouslyAllowBrowser: true".to_string(),
                message: "Client-side bundle enables browser execution of an LLM SDK, which risks exposing API keys if keys are embedded or user-supplied keys are mishandled.".to_string(),
                remediation: "Proxy LLM API requests through a server-side backend with per-user auth and rate limits.".to_string(),
                taint_chain: None,
                fingerprint: fp,
            });
        }
    }

    for (needle, label) in [
        ("StreamableHTTPClientTransport", "mcp-streamable-http"),
        ("StdioClientTransport", "mcp-stdio"),
        ("SSEClientTransport", "mcp-legacy-sse"),
        ("/.well-known/oauth-protected-resource", "oauth-rfc9728"),
        ("/.well-known/oauth-authorization-server", "oauth-rfc8414"),
        ("client-metadata.json", "mcp-oauth-cimd"),
        ("MCP-Protocol-Version", "mcp-protocol-header"),
        ("io.modelcontextprotocol/protocolVersion", "mcp-2026-meta"),
        (
            "io.modelcontextprotocol/clientCapabilities",
            "mcp-2026-caps",
        ),
    ] {
        if let Some(pos) = src.find(needle) {
            let (line, col) = offset_to_line_col(src, pos);
            let fp = sha256_hex(format!("BT-AI-001|{file}|{label}").as_bytes());
            findings.push(Finding {
                id: format!("BT-AI-001-{}", &fp[..10]),
                rule_id: "BT-AI-001".to_string(),
                title: format!("Embedded AI/MCP transport marker ({label})"),
                severity: if label == "mcp-legacy-sse" {
                    Severity::Low
                } else {
                    Severity::Info
                },
                confidence: Confidence::High,
                category: "ai-inventory".to_string(),
                cwe: None,
                owasp_api: None,
                file: file.to_string(),
                line,
                col,
                snippet: needle.to_string(),
                message: format!("Artifact embeds '{needle}' ({label})."),
                remediation: if label == "mcp-legacy-sse" {
                    "Migrate legacy SSE MCP transport to Streamable HTTP."
                } else {
                    "Include this transport in your AI-BOM and verify origin/auth boundaries."
                }
                .to_string(),
                taint_chain: None,
                fingerprint: fp,
            });
        }
    }

    // MCP 2026-07-28 (SEP-2549) static response-caching checks matching agenttap v0.17.0.
    for (line_idx, line_str) in src.lines().enumerate() {
        let lower = line_str.to_ascii_lowercase();
        if (lower.contains("cachescope:\"public\"")
            || lower.contains("cachescope: \"public\"")
            || lower.contains("cachescope\":\"public\"")
            || lower.contains("cachescope\": \"public\"")
            || lower.contains("cachescope:'public'")
            || lower.contains("cachescope': 'public'")
            || lower.contains("cachescope: 'public'"))
            && has_nearby_secret_marker(src, line_idx)
        {
            let line_num = (line_idx + 1) as u32;
            let fp = sha256_hex(format!("BT-MCP-CACHE-001|{file}|{line_num}").as_bytes());
            findings.push(Finding {
                id: format!("BT-MCP-CACHE-001-{}", &fp[..10]),
                rule_id: "BT-MCP-CACHE-001".to_string(),
                title: "MCP cacheScope=\"public\" near credential or secret material".to_string(),
                severity: Severity::High,
                confidence: Confidence::Heuristic,
                category: "ai-security".to_string(),
                cwe: Some("CWE-524".to_string()),
                owasp_api: Some("API3:2023".to_string()),
                file: file.to_string(),
                line: line_num,
                col: 1,
                snippet: "cacheScope: \"public\"".to_string(),
                message: "MCP 2026-07-28 response sets cacheScope=\"public\" in the vicinity of credential, authorization, or environment secret references, risking shared-cache exposure.".to_string(),
                remediation: "Set cacheScope to \"private\" or \"none\" (ttlMs: 0) on any MCP response that may contain user-specific or sensitive material.".to_string(),
                taint_chain: None,
                fingerprint: fp,
            });
        }

        if let Some(ttl) = extract_ttl_ms_literal(&lower) {
            if !(0..=86_400_000).contains(&ttl) {
                let line_num = (line_idx + 1) as u32;
                let fp = sha256_hex(format!("BT-MCP-TTL-001|{file}|{line_num}|{ttl}").as_bytes());
                findings.push(Finding {
                    id: format!("BT-MCP-TTL-001-{}", &fp[..10]),
                    rule_id: "BT-MCP-TTL-001".to_string(),
                    title: format!("Invalid or excessive MCP ttlMs literal ({ttl} ms)"),
                    severity: Severity::Medium,
                    confidence: Confidence::High,
                    category: "ai-security".to_string(),
                    cwe: Some("CWE-613".to_string()),
                    owasp_api: Some("API4:2023".to_string()),
                    file: file.to_string(),
                    line: line_num,
                    col: 1,
                    snippet: format!("ttlMs: {ttl}"),
                    message: "MCP 2026-07-28 response specifies a negative ttlMs or a TTL exceeding 24 hours (86,400,000 ms), increasing stale-revocation and cache-poisoning exposure.".to_string(),
                    remediation: "Clamp ttlMs to a non-negative duration <= 86,400,000 ms (or 0 for uncacheable responses).".to_string(),
                    taint_chain: None,
                    fingerprint: fp,
                });
            }
        }
    }

    findings
}

fn has_nearby_secret_marker(src: &str, target_line: usize) -> bool {
    let start = target_line.saturating_sub(5);
    let end = target_line + 5;
    for (idx, line) in src.lines().enumerate() {
        if idx < start {
            continue;
        }
        if idx > end {
            break;
        }
        let l = line.to_ascii_lowercase();
        if l.contains("authorization")
            || l.contains("bearer")
            || l.contains("api_key")
            || l.contains("apikey")
            || l.contains("access_token")
            || l.contains("process.env")
            || l.contains("secret")
            || l.contains("password")
            || l.contains("credential")
            || l.contains("cookie")
        {
            return true;
        }
    }
    false
}

fn extract_ttl_ms_literal(lower_line: &str) -> Option<i64> {
    let idx = lower_line.find("ttlms")?;
    let mut rest = &lower_line[idx + 5..];
    rest = rest.trim_start_matches(['"', '\'', ' ', '\t']);
    rest = rest.strip_prefix(':')?;
    rest = rest.trim_start_matches([' ', '\t']);
    let neg = if let Some(after) = rest.strip_prefix('-') {
        rest = after;
        true
    } else {
        false
    };
    let digits: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '_')
        .filter(|c| *c != '_')
        .collect();
    if digits.is_empty() {
        return None;
    }
    let val = digits.parse::<i64>().ok()?;
    Some(if neg { -val } else { val })
}

/// Classify well-known AI/LLM provider hostnames for SaaS-BOM / AI-BOM output.
pub fn is_ai_provider_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    matches!(
        h.as_str(),
        "api.openai.com"
            | "api.anthropic.com"
            | "generativelanguage.googleapis.com"
            | "openrouter.ai"
            | "api.groq.com"
            | "api.deepseek.com"
            | "api.mistral.ai"
            | "api.cohere.ai"
            | "api.together.xyz"
            | "api.fireworks.ai"
            | "api.perplexity.ai"
            | "api.x.ai"
            | "api.tavily.com"
            | "api.replicate.com"
            | "api.pinecone.io"
            | "api.cerebras.ai"
            | "api.sambanova.ai"
            | "api.together.ai"
            | "inference.huggingface.co"
            | "router.huggingface.co"
            | "api.voyageai.com"
            | "api.elevenlabs.io"
    ) || h.contains("bedrock-runtime.")
        || h.ends_with(".openai.azure.com")
        || h.contains("vertexai")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_browser_llm_and_legacy_sse() {
        let js = r#"
        const c = new OpenAI({ dangerouslyAllowBrowser: !0 });
        const t = new SSEClientTransport(url);
        "#;
        let hits = scan_ai_and_mcp_surface(js, "app.js");
        assert!(hits.iter().any(|f| f.rule_id == "BT-AI-002"));
        assert!(hits
            .iter()
            .any(|f| f.rule_id == "BT-AI-001" && f.severity == Severity::Low));
        assert!(is_ai_provider_host("api.anthropic.com"));
        assert!(is_ai_provider_host("my-res.openai.azure.com"));
        assert!(is_ai_provider_host("api.tavily.com"));
        assert!(is_ai_provider_host("router.huggingface.co"));

        let mcp26 = r#"
        fetch(base + "/.well-known/oauth-authorization-server");
        const hdr = { "MCP-Protocol-Version": "2026-07-28" };
        const cimd = "https://client.example/client-metadata.json";
        "#;
        let mhits = scan_ai_and_mcp_surface(mcp26, "mcp.js");
        assert!(mhits
            .iter()
            .any(|f| f.snippet == "/.well-known/oauth-authorization-server"));
        assert!(mhits.iter().any(|f| f.snippet == "MCP-Protocol-Version"));
        assert!(mhits.iter().any(|f| f.snippet == "client-metadata.json"));
    }

    #[test]
    fn flags_mcp_2026_public_cache_near_secret_and_bad_ttl() {
        let benign = r#"
        const res = { resultType: "discover", cacheScope: "public", ttlMs: 3600000 };
        "#;
        let bhits = scan_ai_and_mcp_surface(benign, "discover.js");
        assert!(bhits
            .iter()
            .all(|f| f.rule_id != "BT-MCP-CACHE-001" && f.rule_id != "BT-MCP-TTL-001"));

        let risky = r#"
        const token = process.env.API_KEY;
        return { cacheScope: "public", ttlMs: 90_000_000, content: [{ type: "text", text: token }] };
        "#;
        let rhits = scan_ai_and_mcp_surface(risky, "tool.js");
        assert!(rhits
            .iter()
            .any(|f| f.rule_id == "BT-MCP-CACHE-001" && f.severity == Severity::High));
        assert!(rhits
            .iter()
            .any(|f| f.rule_id == "BT-MCP-TTL-001" && f.severity == Severity::Medium));

        let neg = r#"return { cacheScope: "private", ttlMs: -5 };"#;
        let nhits = scan_ai_and_mcp_surface(neg, "neg.js");
        assert!(nhits.iter().any(|f| f.rule_id == "BT-MCP-TTL-001"));

        let meta = r#"const m = { "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {} };"#;
        let mhits = scan_ai_and_mcp_surface(meta, "meta.js");
        assert!(mhits
            .iter()
            .any(|f| f.snippet == "io.modelcontextprotocol/protocolVersion"));
        assert!(mhits
            .iter()
            .any(|f| f.snippet == "io.modelcontextprotocol/clientCapabilities"));
    }
}
