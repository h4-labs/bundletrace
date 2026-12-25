use bt_core::{ComponentRecord, Confidence, ExtensionMetadata};
use serde_json::Value;

#[derive(Debug, Default)]
pub struct ManifestParseOutput {
    pub components: Vec<ComponentRecord>,
    pub extension: Option<ExtensionMetadata>,
    pub lifecycle_scripts: Vec<(String, String)>,
    pub is_vscode_ext: bool,
    pub is_browser_ext: bool,
}

fn npm_purl(name: &str, version: Option<&str>) -> String {
    let encoded = name.replace('@', "%40");
    match version {
        Some(v) if !v.is_empty() => format!("pkg:npm/{encoded}@{v}"),
        _ => format!("pkg:npm/{encoded}"),
    }
}

fn clean_version(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('^')
        .trim_start_matches('~')
        .trim_start_matches(">=")
        .trim_start_matches('=')
        .trim()
        .to_string()
}

pub fn parse_package_json(bytes: &[u8], file_label: &str) -> Option<ManifestParseOutput> {
    let val: Value = serde_json::from_slice(bytes).ok()?;
    let obj = val.as_object()?;
    let mut out = ManifestParseOutput::default();

    let pkg_name = obj.get("name").and_then(Value::as_str).map(str::to_string);
    let pkg_ver = obj
        .get("version")
        .and_then(Value::as_str)
        .map(str::to_string);
    let pkg_lic = obj
        .get("license")
        .and_then(Value::as_str)
        .map(str::to_string);
    let publisher = obj
        .get("publisher")
        .and_then(Value::as_str)
        .map(str::to_string);

    if let Some(name) = &pkg_name {
        out.components.push(ComponentRecord {
            name: name.clone(),
            version: pkg_ver.clone(),
            purl: Some(npm_purl(name, pkg_ver.as_deref())),
            source: "manifest".to_string(),
            license: pkg_lic,
            file: file_label.to_string(),
            sha256: None,
            confidence: Confidence::High,
        });
    }

    for section in ["dependencies", "optionalDependencies"] {
        if let Some(deps) = obj.get(section).and_then(Value::as_object) {
            for (k, v) in deps.iter().take(1_000) {
                let ver = v.as_str().map(clean_version).filter(|s| {
                    !s.is_empty()
                        && !s.starts_with("http")
                        && !s.starts_with("file:")
                        && !s.starts_with("workspace:")
                        && s.chars()
                            .next()
                            .map(|c| c.is_ascii_digit())
                            .unwrap_or(false)
                });
                out.components.push(ComponentRecord {
                    name: k.clone(),
                    purl: Some(npm_purl(k, ver.as_deref())),
                    version: ver,
                    source: "manifest".to_string(),
                    license: None,
                    file: file_label.to_string(),
                    sha256: None,
                    confidence: Confidence::High,
                });
            }
        }
    }

    if let Some(scripts) = obj.get("scripts").and_then(Value::as_object) {
        for hook in ["preinstall", "install", "postinstall", "prepare"] {
            if let Some(cmd) = scripts.get(hook).and_then(Value::as_str) {
                if !cmd.trim().is_empty() {
                    out.lifecycle_scripts
                        .push((hook.to_string(), cmd.to_string()));
                }
            }
        }
    }

    // Detect VS Code extension package.json traits.
    let has_engines_vscode = obj.get("engines").and_then(|e| e.get("vscode")).is_some();
    let activation_events: Vec<String> = obj
        .get("activationEvents")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    if has_engines_vscode || publisher.is_some() || !activation_events.is_empty() {
        out.is_vscode_ext = true;
        let has_wildcard = activation_events.iter().any(|e| e.trim() == "*");
        let has_startup = activation_events
            .iter()
            .any(|e| e.trim() == "onStartupFinished");
        let id = match (&publisher, &pkg_name) {
            (Some(p), Some(n)) => Some(format!("{p}.{n}")),
            _ => pkg_name.clone(),
        };
        out.extension = Some(ExtensionMetadata {
            id,
            name: pkg_name,
            version: pkg_ver,
            publisher,
            activation_events,
            has_wildcard_activation: has_wildcard,
            has_startup_activation: has_startup,
            ..Default::default()
        });
    }

    Some(out)
}

pub fn parse_package_lock_json(bytes: &[u8], file_label: &str) -> Vec<ComponentRecord> {
    let Ok(val) = serde_json::from_slice::<Value>(bytes) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(packages) = val.get("packages").and_then(Value::as_object) {
        for (path_key, meta) in packages.iter().take(5_000) {
            let Some(name_part) = path_key.rsplit("node_modules/").next() else {
                continue;
            };
            if name_part.is_empty() || name_part == path_key {
                continue;
            }
            let ver = meta
                .get("version")
                .and_then(Value::as_str)
                .map(str::to_string);
            let lic = meta
                .get("license")
                .and_then(Value::as_str)
                .map(str::to_string);
            out.push(ComponentRecord {
                purl: Some(npm_purl(name_part, ver.as_deref())),
                name: name_part.to_string(),
                version: ver,
                source: "lockfile".to_string(),
                license: lic,
                file: file_label.to_string(),
                sha256: None,
                confidence: Confidence::High,
            });
        }
    }
    out
}

pub fn parse_browser_manifest(bytes: &[u8], _file_label: &str) -> Option<ManifestParseOutput> {
    let val: Value = serde_json::from_slice(bytes).ok()?;
    let obj = val.as_object()?;
    let mv = obj
        .get("manifest_version")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())?;
    let permissions: Vec<String> = obj
        .get("permissions")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let host_permissions: Vec<String> = obj
        .get("host_permissions")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let content_script_matches: Vec<String> = obj
        .get("content_scripts")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .flat_map(|cs| {
                    cs.get("matches")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default();

    let mut has_csp = false;
    let mut csp_issues = Vec::new();
    match obj.get("content_security_policy") {
        Some(Value::String(s)) => {
            has_csp = true;
            inspect_csp(s, &mut csp_issues);
        }
        Some(Value::Object(map)) => {
            has_csp = true;
            for v in map.values().filter_map(Value::as_str) {
                inspect_csp(v, &mut csp_issues);
            }
        }
        _ => {}
    }

    Some(ManifestParseOutput {
        components: Vec::new(),
        lifecycle_scripts: Vec::new(),
        is_vscode_ext: false,
        is_browser_ext: true,
        extension: Some(ExtensionMetadata {
            id: obj.get("name").and_then(Value::as_str).map(str::to_string),
            name: obj.get("name").and_then(Value::as_str).map(str::to_string),
            version: obj
                .get("version")
                .and_then(Value::as_str)
                .map(str::to_string),
            publisher: obj
                .get("author")
                .and_then(Value::as_str)
                .map(str::to_string),
            manifest_version: Some(mv),
            permissions,
            host_permissions,
            activation_events: Vec::new(),
            content_script_matches,
            has_csp,
            csp_issues,
            has_wildcard_activation: false,
            has_startup_activation: false,
        }),
    })
}

fn inspect_csp(csp: &str, issues: &mut Vec<String>) {
    let lower = csp.to_ascii_lowercase();
    if lower.contains("'unsafe-eval'") {
        issues.push("CSP permits 'unsafe-eval'".to_string());
    }
    if lower.contains("'unsafe-inline'") {
        issues.push("CSP permits 'unsafe-inline'".to_string());
    }
    if lower.contains("http://")
        && !lower.contains("http://localhost")
        && !lower.contains("http://127.0.0.1")
    {
        issues.push("CSP permits non-localhost http:// source".to_string());
    }
    if lower.contains("script-src *") || lower.contains("default-src *") {
        issues.push("CSP permits wildcard script/default source".to_string());
    }
}
