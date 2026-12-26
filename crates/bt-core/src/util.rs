use regex::Regex;
use std::sync::OnceLock;
use url::Url;

/// Normalize route paths so static bundles, passive HAR captures, and OpenAPI specs align cleanly.
/// Examples:
/// - `/api/v1/users/12345` -> `/api/v1/users/{id}`
/// - `/api/items/550e8400-e29b-41d4-a716-446655440000` -> `/api/items/{uuid}`
/// - `/api/orders/${orderId}/cancel` -> `/api/orders/{param}/cancel`
/// - `/api/users/:id` -> `/api/users/{param}`
pub fn normalize_route_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_query = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    let path_only = if let Ok(u) = Url::parse(without_query) {
        u.path().to_string()
    } else if without_query.starts_with('/') {
        without_query.to_string()
    } else if let Some(idx) = without_query.find('/') {
        without_query[idx..].to_string()
    } else {
        format!("/{without_query}")
    };

    static UUID_RE: OnceLock<Regex> = OnceLock::new();
    static HEX_RE: OnceLock<Regex> = OnceLock::new();
    static NUM_RE: OnceLock<Regex> = OnceLock::new();
    static TMPL_RE: OnceLock<Regex> = OnceLock::new();
    static PARAM_RE: OnceLock<Regex> = OnceLock::new();

    let uuid_re = UUID_RE.get_or_init(|| {
        Regex::new(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
            .expect("re")
    });
    let hex_re = HEX_RE.get_or_init(|| Regex::new(r"(?i)^[0-9a-f]{24,64}$").expect("re"));
    let num_re = NUM_RE.get_or_init(|| Regex::new(r"^\d+$").expect("re"));
    let tmpl_re = TMPL_RE.get_or_init(|| Regex::new(r"\$\{[^}]*\}").expect("re"));
    let param_re = PARAM_RE.get_or_init(|| Regex::new(r"^:[A-Za-z_][A-Za-z0-9_]*$").expect("re"));

    let mut segs = Vec::new();
    for seg in path_only.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg.contains("${") {
            let replaced = tmpl_re.replace_all(seg, "{param}");
            segs.push(replaced.into_owned());
        } else if (seg.starts_with('{') && seg.ends_with('}') && seg.len() > 2)
            || param_re.is_match(seg)
        {
            segs.push("{param}".to_string());
        } else if uuid_re.is_match(seg) {
            segs.push("{uuid}".to_string());
        } else if hex_re.is_match(seg) || num_re.is_match(seg) {
            segs.push("{id}".to_string());
        } else {
            segs.push(seg.to_string());
        }
    }
    if segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segs.join("/"))
    }
}

/// Extract host + scheme when a string is an absolute http(s)/ws(s) URL with a valid host.
pub fn parse_host_scheme(raw: &str) -> Option<(String, String)> {
    let parsed = Url::parse(raw.trim()).ok()?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https" | "ws" | "wss") {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    if !is_valid_service_host(&host) {
        return None;
    }
    Some((host, scheme))
}

/// Filter out URL template placeholders (`${host}`, `...`, single-char labels) from SaaS-BOM hosts.
pub fn is_valid_service_host(host: &str) -> bool {
    let h = host.trim();
    if h.is_empty() || h.len() > 253 {
        return false;
    }
    if h.contains('$')
        || h.contains('{')
        || h.contains('}')
        || h.contains('%')
        || h.contains('*')
        || h.contains("..")
    {
        return false;
    }
    let unbracketed = h.trim_start_matches('[').trim_end_matches(']');
    if unbracketed.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if !h.contains('.') {
        return false;
    }
    let labels: Vec<&str> = h.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty()
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    labels
        .last()
        .map(|tld| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
        .unwrap_or(false)
}

/// Classify an external host into a coarse SaaS-BOM category.
pub fn classify_service_host(host: &str) -> &'static str {
    let h = host.to_ascii_lowercase();
    if h.parse::<std::net::IpAddr>().is_ok() {
        return "raw-ip";
    }
    if h.contains("discord.com") && h.contains("webhook")
        || h.contains("hooks.slack.com")
        || h.contains("api.telegram.org")
    {
        return "webhook";
    }
    if h.contains("mcp.") || h.contains("modelcontext") {
        return "mcp";
    }
    if matches!(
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
    ) || h.contains("bedrock-runtime.")
        || h.ends_with(".openai.azure.com")
    {
        return "ai-provider";
    }
    if h.contains("sentry.io")
        || h.contains("datadoghq.")
        || h.contains("segment.io")
        || h.contains("posthog.com")
        || h.contains("mixpanel.com")
        || h.contains("google-analytics.com")
        || h.contains("amplitude.com")
        || h.contains("bugsnag.com")
    {
        return "telemetry";
    }
    if h.contains("auth0.com")
        || h.contains("clerk.")
        || h.contains("okta.com")
        || h.contains("cognito")
        || h.contains("login.microsoftonline.com")
        || h.contains("accounts.google.com")
    {
        return "auth";
    }
    if h.contains("supabase.")
        || h.contains("firebaseio.com")
        || h.contains("googleapis.com")
        || h.contains("amazonaws.com")
        || h.contains("blob.core.windows.net")
        || h.contains("r2.cloudflarestorage.com")
        || h.contains("workers.dev")
        || h.contains("pages.dev")
        || h.contains("vercel.app")
        || h.contains("stripe.com")
        || h.contains("openai.com")
        || h.contains("anthropic.com")
    {
        return "saas";
    }
    if h.starts_with("api.") || h.contains(".api.") {
        return "api";
    }
    "unknown"
}

/// Precomputed line-start byte offsets for O(log L) offset -> (line, col) lookups.
pub struct LineIndex {
    len: usize,
    starts: Vec<usize>,
}

impl LineIndex {
    pub fn new(text: &str) -> Self {
        let bytes = text.as_bytes();
        let mut starts = vec![0usize];
        for (idx, &b) in bytes.iter().enumerate() {
            if b == b'\n' {
                starts.push(idx + 1);
            }
        }
        Self {
            len: bytes.len(),
            starts,
        }
    }

    pub fn line_col(&self, offset: usize) -> (u32, u32) {
        let clamped = offset.min(self.len);
        let line_idx = self
            .starts
            .partition_point(|&s| s <= clamped)
            .saturating_sub(1);
        let line_start = self.starts[line_idx];
        (
            line_idx as u32 + 1,
            clamped.saturating_sub(line_start) as u32 + 1,
        )
    }
}

/// Convert a byte offset inside UTF-8 text to 1-indexed (line, col).
pub fn offset_to_line_col(text: &str, offset: usize) -> (u32, u32) {
    let clamped = offset.min(text.len());
    let mut line = 1u32;
    let mut line_start = 0usize;
    for (idx, b) in text.as_bytes()[..clamped].iter().enumerate() {
        if *b == b'\n' {
            line += 1;
            line_start = idx + 1;
        }
    }
    let col = clamped.saturating_sub(line_start) as u32 + 1;
    (line, col)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_index_matches_linear_lookup() {
        let sample = "alpha\nbeta\r\n\u{00E9}gamma\n";
        let idx = LineIndex::new(sample);
        for off in 0..=sample.len() + 2 {
            assert_eq!(
                idx.line_col(off),
                offset_to_line_col(sample, off),
                "off={off}"
            );
        }
    }

    #[test]
    fn normalizes_paths_across_formats() {
        assert_eq!(
            normalize_route_path("/api/users/42?token=abc"),
            "/api/users/{id}"
        );
        assert_eq!(
            normalize_route_path(
                "https://example.com/v1/items/550e8400-e29b-41d4-a716-446655440000"
            ),
            "/v1/items/{uuid}"
        );
        assert_eq!(
            normalize_route_path("/api/users/${id}/roles"),
            "/api/users/{param}/roles"
        );
        assert_eq!(
            normalize_route_path("/api/users/:userId/roles"),
            "/api/users/{param}/roles"
        );
    }

    #[test]
    fn classifies_hosts() {
        assert_eq!(classify_service_host("127.0.0.1"), "raw-ip");
        assert_eq!(classify_service_host("o123.ingest.sentry.io"), "telemetry");
        assert_eq!(classify_service_host("xyz.supabase.co"), "saas");
        assert_eq!(classify_service_host("mcp.example.com"), "mcp");
    }
}
