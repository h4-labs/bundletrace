use bt_core::{ComponentRecord, Confidence, ScanLimits};
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Debug, Default)]
pub struct SourceMapInfo {
    pub components: Vec<ComponentRecord>,
    pub sources_count: usize,
    pub has_sources_content: bool,
    pub embedded_sources: Vec<(String, String)>,
}

/// Extract package names and optional original sourcesContent from a JS sourcemap (.map).
pub fn parse_sourcemap(
    bytes: &[u8],
    file_label: &str,
    limits: &ScanLimits,
) -> Option<SourceMapInfo> {
    if bytes.len() > limits.max_sourcemap_bytes {
        return None;
    }
    let val: Value = serde_json::from_slice(bytes).ok()?;
    let sources = val.get("sources").and_then(Value::as_array)?;
    let contents = val.get("sourcesContent").and_then(Value::as_array);

    let mut info = SourceMapInfo {
        sources_count: sources.len(),
        has_sources_content: contents.is_some(),
        ..Default::default()
    };
    let mut pkgs = BTreeSet::new();

    for (idx, s) in sources.iter().enumerate().take(10_000) {
        let Some(src_path) = s.as_str() else {
            continue;
        };
        if let Some(pkg) = extract_node_module_name(src_path) {
            pkgs.insert(pkg);
        }
        if let Some(arr) = contents {
            if info.embedded_sources.len() < 128 {
                if let Some(text) = arr.get(idx).and_then(Value::as_str) {
                    if text.len() <= 512 * 1024
                        && !src_path.contains("node_modules/")
                        && !src_path.contains("..")
                    {
                        info.embedded_sources
                            .push((format!("{file_label}::{src_path}"), text.to_string()));
                    }
                }
            }
        }
    }

    info.components = pkgs
        .into_iter()
        .map(|name| ComponentRecord {
            purl: Some(format!("pkg:npm/{}", name.replace('@', "%40"))),
            name,
            version: None,
            source: "sourcemap".to_string(),
            license: None,
            file: file_label.to_string(),
            sha256: None,
            integrity: None,
            resolved: None,
            has_install_script: false,
            confidence: Confidence::High,
        })
        .collect();
    Some(info)
}

fn extract_node_module_name(path: &str) -> Option<String> {
    let norm = path.replace('\\', "/");
    let after = norm.rsplit("node_modules/").next()?;
    if after == norm {
        return None;
    }
    let mut parts = after.split('/');
    let first = parts.next()?;
    if first.is_empty() || first.starts_with('.') {
        return None;
    }
    if first.starts_with('@') {
        let second = parts.next()?;
        if second.is_empty() {
            return None;
        }
        Some(format!("{first}/{second}"))
    } else {
        Some(first.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_scoped_and_unscoped_packages_from_sourcemap() {
        let map = br#"{
            "version": 3,
            "sources": [
                "webpack:///./node_modules/lodash-es/clone.js",
                "webpack:///./node_modules/@radix-ui/react-dialog/index.js",
                "webpack:///./src/api.ts"
            ]
        }"#;
        let info = parse_sourcemap(map, "app.js.map", &ScanLimits::default()).unwrap();
        let names: Vec<_> = info.components.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, vec!["@radix-ui/react-dialog", "lodash-es"]);
    }
}
