use bt_core::{ComponentRecord, Confidence};
use std::collections::BTreeSet;

/// Identify JS bundler signatures present in a bundle without executing code.
pub fn detect_bundlers(src: &str) -> Vec<&'static str> {
    let mut out = Vec::new();
    let sample = if src.len() > 256 * 1024 {
        let mut end = 256 * 1024;
        while end > 0 && !src.is_char_boundary(end) {
            end -= 1;
        }
        &src[..end]
    } else {
        src
    };
    for (needle, name) in [
        ("__webpack_require__", "webpack"),
        ("webpackChunk", "webpack"),
        ("__turbopack_load__", "turbopack"),
        ("__vitePreload", "vite"),
        ("__toESM(", "esbuild"),
        ("parcelRequire", "parcel"),
        ("__rolldown", "rolldown"),
    ] {
        if sample.contains(needle) && !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// Recover heuristic component entries from structural signatures of widely bundled npm packages
/// when lockfiles, package.json, and sourcemaps are absent.
pub fn detect_inlined_deps(src: &str, file: &str) -> Vec<ComponentRecord> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();

    const SIGNATURES: &[(&str, &str)] = &[
        ("react.element", "react"),
        ("react.transitional.element", "react"),
        (
            "__SECRET_INTERNALS_DO_NOT_USE_OR_YOU_WILL_BE_FIRED",
            "react",
        ),
        ("DOMPurify.sanitize", "dompurify"),
        ("axios.isAxiosError", "axios"),
        ("sentry.io/api/", "@sentry/browser"),
        ("posthog.com", "posthog-js"),
        ("supabase-js", "@supabase/supabase-js"),
        ("firebaseio.com", "firebase"),
        ("js.stripe.com", "@stripe/stripe-js"),
        ("StreamableHTTPClientTransport", "@modelcontextprotocol/sdk"),
        ("StdioClientTransport", "@modelcontextprotocol/sdk"),
        ("ListToolsRequestSchema", "@modelcontextprotocol/sdk"),
        ("react-server-dom-webpack", "react-server-dom-webpack"),
        ("react-server-dom-turbopack", "react-server-dom-turbopack"),
        ("react-server-dom-parcel", "react-server-dom-parcel"),
        ("dangerouslyAllowBrowser", "openai-or-anthropic-sdk"),
        ("node-forge", "node-forge"),
        ("CryptoJS", "crypto-js"),
        ("socket.io", "socket.io-client"),
    ];

    for (needle, pkg) in SIGNATURES {
        if src.contains(needle) && seen.insert(*pkg) {
            let encoded = pkg.replace('@', "%40");
            out.push(ComponentRecord {
                name: (*pkg).to_string(),
                version: None,
                purl: Some(format!("pkg:npm/{encoded}")),
                source: "fingerprint".to_string(),
                license: None,
                file: file.to_string(),
                sha256: None,
                integrity: None,
                resolved: None,
                has_install_script: false,
                confidence: Confidence::Heuristic,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_webpack_and_inlined_packages() {
        let js = r#"
        var a = __webpack_require__(1);
        const s = Symbol.for("react.transitional.element");
        const t = new StreamableHTTPClientTransport(url);
        "#;
        assert_eq!(detect_bundlers(js), vec!["webpack"]);
        let comps = detect_inlined_deps(js, "chunk.js");
        let names: Vec<_> = comps.iter().map(|c| c.name.as_str()).collect();
        assert!(names.contains(&"react"));
        assert!(names.contains(&"@modelcontextprotocol/sdk"));
    }
}
