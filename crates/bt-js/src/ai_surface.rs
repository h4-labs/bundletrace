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

    findings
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
}
