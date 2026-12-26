use regex::{Regex, RegexSet};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;
use url::Url;

/// Compute lowercase hexadecimal SHA-256 digest of bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Safe UTF-8 truncation by Unicode scalar count.
pub fn truncate_safe(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(3)).collect();
    out.push_str("...");
    out
}

/// Returns true when a header, query parameter, cookie, or JSON key likely carries a secret.
pub fn is_secret_key(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    // Non-secret metadata suffixes that frequently trigger keyword noise.
    for suffix in [
        "_ttl",
        "_expires",
        "_expiry",
        "_header",
        "_algorithm",
        "_capacity",
        "_window",
        "_length",
        "_version",
        "_enabled",
        "_format",
        "_url",
        "_endpoint",
        "_name",
        "_id",
    ] {
        if lower.ends_with(suffix) && !lower.contains("session_id") {
            return false;
        }
    }
    matches!(
        lower.as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "x-api-key"
            | "x-auth-token"
            | "x-access-token"
            | "x-csrf-token"
            | "x-xsrf-token"
            | "x-amz-security-token"
            | "x-supabase-auth"
            | "apikey"
            | "api-key"
            | "api_key"
            | "access_token"
            | "refresh_token"
            | "id_token"
            | "client_secret"
            | "private_key"
            | "secret"
            | "password"
            | "passwd"
            | "token"
            | "auth"
            | "sig"
            | "signature"
            | "code"
            | "code_verifier"
            | "session"
            | "sessionid"
            | "session_id"
            | "jwt"
            | "bearer"
            | "x-api-secret"
    ) || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("api_key")
        || lower.contains("api-key")
        || lower.contains("apikey")
        || lower.contains("authorization")
        || lower.contains("private_key")
        || lower.contains("client_secret")
        || lower.contains("credential")
        || lower.contains("cookie")
}

/// Produce a non-reversible hint without leaking raw credential material.
pub fn redact_secret(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return "[empty]".to_string();
    }
    let len = trimmed.len();
    let prefix: String = if trimmed.len() >= 10 {
        trimmed.chars().take(4).collect()
    } else {
        String::new()
    };
    if prefix.is_empty() {
        format!("[redacted len={len}]")
    } else {
        format!("{prefix}...[redacted len={len}]")
    }
}

pub struct SecretMatch {
    pub kind: &'static str,
    pub hint: String,
}

const SECRET_SPECS: &[(&str, &str)] = &[
    ("aws-access-key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    (
        "github-token",
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b",
    ),
    ("github-pat", r"\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
    (
        "openai-or-anthropic-key",
        r"\bsk-(?:(?:proj|ant)-[A-Za-z0-9_-]{32,}|[A-Za-z0-9]{40,})\b",
    ),
    ("slack-token", r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    ("stripe-live-key", r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b"),
    ("google-api-key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    (
        "jwt",
        r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
    ),
    (
        "pem-private-key",
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:\r?\n|\\n|\s)+[A-Za-z0-9+/=]{32,}",
    ),
    (
        "discord-webhook",
        r"https?://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{20,}",
    ),
    ("telegram-bot-token", r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"),
];

fn secret_pattern_set() -> &'static RegexSet {
    static SET: OnceLock<RegexSet> = OnceLock::new();
    SET.get_or_init(|| RegexSet::new(SECRET_SPECS.iter().map(|(_, pat)| *pat)).expect("regex set"))
}

fn secret_patterns() -> &'static Vec<(&'static str, Regex)> {
    static PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        SECRET_SPECS
            .iter()
            .map(|(kind, pat)| (*kind, Regex::new(pat).expect("regex")))
            .collect()
    })
}

/// Inspect a string literal for high-confidence credential patterns. Returns redacted hints only.
pub fn detect_secret(s: &str) -> Option<SecretMatch> {
    if s.len() < 16 || s.len() > 8192 {
        return None;
    }
    let matches = secret_pattern_set().matches(s);
    if !matches.matched_any() {
        return None;
    }
    let idx = matches.iter().next()?;
    let (kind, re) = &secret_patterns()[idx];
    let m = re.find(s)?;
    Some(SecretMatch {
        kind,
        hint: redact_secret(m.as_str()),
    })
}

/// Scrub any known secret patterns found inside free-form text/snippets.
pub fn scrub_text(s: &str) -> String {
    let mut out = s.to_string();
    for (_kind, re) in secret_patterns() {
        out = re
            .replace_all(&out, |caps: &regex::Captures<'_>| redact_secret(&caps[0]))
            .into_owned();
    }
    out
}

/// Redact userinfo and secret query parameter values from a URL while returning query keys.
pub fn redact_url(raw: &str) -> (String, Vec<String>, bool) {
    let Ok(mut parsed) = Url::parse(raw) else {
        return (scrub_text(raw), Vec::new(), false);
    };
    let mut had_userinfo = false;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        had_userinfo = true;
        let _ = parsed.set_username("redacted");
        let _ = parsed.set_password(None);
    }
    let mut keys = Vec::new();
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| {
            let key = k.into_owned();
            keys.push(key.clone());
            if is_secret_key(&key) || detect_secret(&v).is_some() {
                (key, "REDACTED".to_string())
            } else {
                (key, v.into_owned())
            }
        })
        .collect();
    if !pairs.is_empty() {
        parsed.query_pairs_mut().clear().extend_pairs(pairs);
    }
    (parsed.to_string(), keys, had_userinfo)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_tokens_without_leaking_value() {
        let fake_gh = ["ghp_", "1234567890", "abcdefghij", "1234567890", "ab"].concat();
        let found = detect_secret(&fake_gh).expect("must detect");
        assert_eq!(found.kind, "github-token");
        assert!(!found.hint.contains("1234567890"));
        assert!(found.hint.contains("redacted"));

        // Locale/chunk names like sk-SK-<hash> must not trigger OpenAI/Anthropic key detection.
        assert!(detect_secret("./sk-SK-AB12CD34EF56GH78.js").is_none());
        let fake_sk = ["sk-", &"A".repeat(42)].concat();
        assert_eq!(
            detect_secret(&fake_sk).unwrap().kind,
            "openai-or-anthropic-key"
        );
    }

    #[test]
    fn redacts_url_userinfo_and_secret_query() {
        let url = "https://alice:hunter2@api.example.com/v1/items?token=supersecretvalue&page=2";
        let (clean, keys, userinfo) = redact_url(url);
        assert!(userinfo);
        assert!(!clean.contains("hunter2"));
        assert!(!clean.contains("supersecretvalue"));
        assert!(clean.contains("page=2"));
        assert_eq!(keys, vec!["token", "page"]);
    }

    #[test]
    fn metadata_suffixes_not_flagged_as_secret() {
        assert!(!is_secret_key("oauth_token_ttl"));
        assert!(!is_secret_key("api_key_header"));
        assert!(is_secret_key("Authorization"));
        assert!(is_secret_key("x-api-key"));
    }
}
