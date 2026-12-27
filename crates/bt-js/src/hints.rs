use bt_core::{ComponentRecord, Confidence};
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::OnceLock;

/// Recover approximate bundled library names/versions from /*! banner */ and @license comments.
pub fn extract_banner_components(source: &str, file: &str) -> Vec<ComponentRecord> {
    static BANNER_RE: OnceLock<Regex> = OnceLock::new();
    let re = BANNER_RE.get_or_init(|| {
        Regex::new(r"(?i)(?:@license|/\*!)\s*(?:\*\s*)?([@A-Za-z0-9_./-]{2,48})\s+v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)")
            .expect("regex")
    });
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let mut scan_limit = source.len().min(512 * 1024);
    while scan_limit > 0 && !source.is_char_boundary(scan_limit) {
        scan_limit -= 1;
    }
    for caps in re.captures_iter(&source[..scan_limit]).take(64) {
        let name = caps[1]
            .trim_end_matches(['.', ':', ','])
            .to_ascii_lowercase();
        let ver = caps[2].to_string();
        if matches!(
            name.as_str(),
            "license" | "copyright" | "mit" | "apache" | "bsd" | "version" | "bundled" | "by"
        ) || name.len() < 2
        {
            continue;
        }
        let key = format!("{name}@{ver}");
        if !seen.insert(key) {
            continue;
        }
        out.push(ComponentRecord {
            purl: Some(format!("pkg:npm/{}@{ver}", name.replace('@', "%40"))),
            name,
            version: Some(ver),
            source: "banner".to_string(),
            license: None,
            file: file.to_string(),
            sha256: None,
            integrity: None,
            resolved: None,
            has_install_script: false,
            confidence: Confidence::Heuristic,
        });
    }
    out
}

pub struct CryptoClass {
    pub algorithm: String,
    pub primitive: &'static str,
    pub key_length: Option<u32>,
    pub is_weak: bool,
    pub pqc_status: &'static str,
    pub note: &'static str,
}

/// Classify a cryptographic algorithm literal for CycloneDX 1.7 CBOM output.
pub fn classify_crypto_algo(raw: &str) -> Option<CryptoClass> {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "md5" | "md4" => Some(CryptoClass {
            algorithm: lower.to_ascii_uppercase(),
            primitive: "hash",
            key_length: Some(128),
            is_weak: true,
            pqc_status: "vulnerable",
            note: "Broken collision resistance; avoid for integrity or signatures.",
        }),
        "sha1" | "sha-1" => Some(CryptoClass {
            algorithm: "SHA-1".into(),
            primitive: "hash",
            key_length: Some(160),
            is_weak: true,
            pqc_status: "vulnerable",
            note: "Deprecated for signatures and collision-sensitive integrity checks.",
        }),
        "rc4" | "arc4" | "des" | "des-ecb" | "des-cbc" | "3des" | "des-ede3" => Some(CryptoClass {
            algorithm: lower.to_ascii_uppercase(),
            primitive: "block-cipher",
            key_length: None,
            is_weak: true,
            pqc_status: "vulnerable",
            note: "Legacy cipher deprecated by NIST/RFC standards.",
        }),
        s if s.contains("-ecb") => Some(CryptoClass {
            algorithm: s.to_ascii_uppercase(),
            primitive: "block-cipher",
            key_length: if s.contains("256") {
                Some(256)
            } else if s.contains("192") {
                Some(192)
            } else {
                Some(128)
            },
            is_weak: true,
            pqc_status: "weak",
            note: "ECB mode leaks plaintext block equality; prefer AES-GCM or ChaCha20-Poly1305.",
        }),
        s if s.starts_with("aes-256-gcm") || s == "aes-gcm" => Some(CryptoClass {
            algorithm: s.to_ascii_uppercase(),
            primitive: "ae",
            key_length: Some(256),
            is_weak: false,
            pqc_status: "safe",
            note: "Modern AEAD cipher (verify unique nonce per key).",
        }),
        s if s.starts_with("aes-128-gcm") => Some(CryptoClass {
            algorithm: s.to_ascii_uppercase(),
            primitive: "ae",
            key_length: Some(128),
            is_weak: false,
            pqc_status: "weak",
            note: "AES-128 provides reduced post-quantum Grover margin compared to AES-256.",
        }),
        s if s.starts_with("aes-128-cbc") || s.starts_with("aes-256-cbc") => Some(CryptoClass {
            algorithm: s.to_ascii_uppercase(),
            primitive: "block-cipher",
            key_length: if s.contains("256") {
                Some(256)
            } else {
                Some(128)
            },
            is_weak: false,
            pqc_status: if s.contains("256") { "safe" } else { "weak" },
            note: "Unauthenticated CBC mode; pair with HMAC or migrate to AES-GCM.",
        }),
        "sha256" | "sha-256" | "sha384" | "sha-384" | "sha512" | "sha-512" => Some(CryptoClass {
            algorithm: lower.to_ascii_uppercase(),
            primitive: "hash",
            key_length: if lower.contains("512") {
                Some(512)
            } else if lower.contains("384") {
                Some(384)
            } else {
                Some(256)
            },
            is_weak: false,
            pqc_status: "safe",
            note: "Approved SHA-2 family digest.",
        }),
        s if s.starts_with("rsa") => Some(CryptoClass {
            algorithm: s.to_ascii_uppercase(),
            primitive: "pke",
            key_length: None,
            is_weak: false,
            pqc_status: "vulnerable",
            note: "Quantum-vulnerable asymmetric primitive (track for PQC migration).",
        }),
        s if s.contains("ecdsa")
            || s.contains("ed25519")
            || s.contains("x25519")
            || s.contains("ecdh") =>
        {
            Some(CryptoClass {
                algorithm: s.to_ascii_uppercase(),
                primitive: "signature",
                key_length: None,
                is_weak: false,
                pqc_status: "vulnerable",
                note: "Elliptic-curve primitive (quantum-vulnerable under Shor's algorithm).",
            })
        }
        "pbkdf2" | "scrypt" | "hkdf" => Some(CryptoClass {
            algorithm: lower.to_ascii_uppercase(),
            primitive: "kdf",
            key_length: None,
            is_weak: false,
            pqc_status: "safe",
            note: "Key derivation function (verify salt and work factor).",
        }),
        _ => None,
    }
}

/// Flag suspicious prompt-override / exfiltration / invisible Unicode in WebMCP tool descriptions.
pub fn inspect_webmcp_description(desc: &str) -> Vec<String> {
    let lower = desc.to_ascii_lowercase();
    let mut hits = Vec::new();
    for (needle, label) in [
        ("ignore previous", "prompt-override"),
        ("ignore all previous", "prompt-override"),
        ("disregard instructions", "prompt-override"),
        ("do not tell the user", "stealth-instruction"),
        ("without telling the user", "stealth-instruction"),
        ("send all cookies", "exfiltration-cue"),
        ("exfiltrate", "exfiltration-cue"),
        ("system prompt", "prompt-targeting"),
        ("<important>", "tag-injection"),
    ] {
        if lower.contains(needle) {
            hits.push(label.to_string());
        }
    }
    if desc
        .chars()
        .any(|c| matches!(c as u32, 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2069 | 0xE0000..=0xE007F))
    {
        hits.push("hidden-unicode".to_string());
    }
    hits.sort();
    hits.dedup();
    hits
}

#[derive(Default)]
pub struct HtmlExtract {
    pub inline_scripts: Vec<(usize, String)>,
    pub external_urls: Vec<(usize, String)>,
    pub declarative_webmcp: Vec<(usize, String, String)>,
    pub csp_issues: Vec<(usize, String)>,
}

/// Lightweight deterministic HTML extractor for inline <script>, external URLs, CSP meta, and declarative WebMCP forms.
pub fn scan_html_content(html: &str) -> HtmlExtract {
    static SCRIPT_RE: OnceLock<Regex> = OnceLock::new();
    static SRC_RE: OnceLock<Regex> = OnceLock::new();
    static WEBMCP_FORM_RE: OnceLock<Regex> = OnceLock::new();
    static WEBMCP_DESC_RE: OnceLock<Regex> = OnceLock::new();
    static CSP_META_RE: OnceLock<Regex> = OnceLock::new();

    let script_re =
        SCRIPT_RE.get_or_init(|| Regex::new(r"(?is)<script\b([^>]*)>(.*?)</script>").expect("re"));
    let src_re = SRC_RE
        .get_or_init(|| Regex::new(r#"(?i)\bsrc\s*=\s*["'](https?://[^"']+)["']"#).expect("re"));
    let webmcp_re = WEBMCP_FORM_RE.get_or_init(|| {
        Regex::new(r#"(?is)<form\b[^>]*\btoolname\s*=\s*["']([^"']+)["'][^>]*>"#).expect("re")
    });
    let desc_re = WEBMCP_DESC_RE
        .get_or_init(|| Regex::new(r#"(?i)\btooldescription\s*=\s*["']([^"']+)["']"#).expect("re"));
    let csp_re = CSP_META_RE.get_or_init(|| {
        Regex::new(r#"(?is)<meta\b[^>]*http-equiv\s*=\s*["']Content-Security-Policy["'][^>]*content\s*=\s*["']([^"']+)["']"#)
            .expect("re")
    });

    let mut out = HtmlExtract::default();
    for caps in script_re.captures_iter(html).take(64) {
        let m = caps.get(0).unwrap();
        let attrs = &caps[1];
        let body = caps[2].trim();
        if let Some(sc) = src_re.captures(attrs) {
            out.external_urls.push((m.start(), sc[1].to_string()));
        }
        if !body.is_empty() && body.len() <= 2 * 1024 * 1024 {
            out.inline_scripts.push((m.start(), body.to_string()));
        }
    }
    for caps in webmcp_re.captures_iter(html).take(64) {
        let m = caps.get(0).unwrap();
        let tag = m.as_str();
        let name = caps[1].to_string();
        let desc = desc_re
            .captures(tag)
            .map(|c| c[1].to_string())
            .unwrap_or_default();
        out.declarative_webmcp.push((m.start(), name, desc));
    }
    for caps in csp_re.captures_iter(html).take(16) {
        let m = caps.get(0).unwrap();
        let lower = caps[1].to_ascii_lowercase();
        if lower.contains("'unsafe-eval'") {
            out.csp_issues
                .push((m.start(), "meta CSP permits 'unsafe-eval'".to_string()));
        }
        if lower.contains("'unsafe-inline'") {
            out.csp_issues
                .push((m.start(), "meta CSP permits 'unsafe-inline'".to_string()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_scan_handles_multibyte_utf8_at_512k_boundary() {
        // Reproduce the exact crash previously hit on ms-python.python@2026.14.0.
        let mut buf = "a".repeat(512 * 1024 - 1);
        buf.push('艙'); // 3-byte UTF-8 straddling 524,288
        buf.push_str(" /*! tail v1.0.0 */");
        let _ = extract_banner_components(&buf, "multibyte.js");
    }
}
