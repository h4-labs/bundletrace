use bt_core::{ComponentRecord, Confidence, ExtensionMetadata};
use serde_json::Value;

#[derive(Debug, Clone, Default)]
pub struct ElectronConfigAudit {
    pub file: String,
    pub has_fuses_block: bool,
    pub fuses: std::collections::BTreeMap<String, bool>,
}

#[derive(Debug, Default)]
pub struct ManifestParseOutput {
    pub components: Vec<ComponentRecord>,
    pub extension: Option<ExtensionMetadata>,
    pub lifecycle_scripts: Vec<(String, String)>,
    pub electron_dep_version: Option<String>,
    pub electron_config: Option<ElectronConfigAudit>,
    pub is_vscode_ext: bool,
    pub is_browser_ext: bool,
}

fn extract_electron_fuses_map(val: &Value) -> std::collections::BTreeMap<String, bool> {
    let mut map = std::collections::BTreeMap::new();
    if let Some(obj) = val.as_object() {
        for (k, v) in obj {
            if let Some(b) = v.as_bool() {
                map.insert(k.to_ascii_lowercase(), b);
            }
        }
    }
    map
}

pub fn parse_electron_builder_config(
    bytes: &[u8],
    file_label: &str,
) -> Option<ElectronConfigAudit> {
    let val: Value = serde_yaml_ng::from_slice(bytes).ok()?;
    let obj = val.as_object()?;
    if let Some(fuses_val) = obj.get("electronFuses") {
        let fuses = extract_electron_fuses_map(fuses_val);
        Some(ElectronConfigAudit {
            file: file_label.to_string(),
            has_fuses_block: fuses_val.is_object(),
            fuses,
        })
    } else {
        Some(ElectronConfigAudit {
            file: file_label.to_string(),
            has_fuses_block: false,
            fuses: std::collections::BTreeMap::new(),
        })
    }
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
                if k == "electron" && out.electron_dep_version.is_none() {
                    out.electron_dep_version = ver.clone();
                }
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

    if out.electron_dep_version.is_none() {
        if let Some(dev_deps) = obj.get("devDependencies").and_then(Value::as_object) {
            if let Some(v) = dev_deps.get("electron").and_then(Value::as_str) {
                let ver = clean_version(v);
                if !ver.is_empty()
                    && !ver.starts_with("http")
                    && !ver.starts_with("file:")
                    && !ver.starts_with("workspace:")
                    && ver
                        .chars()
                        .next()
                        .map(|c| c.is_ascii_digit())
                        .unwrap_or(false)
                {
                    out.electron_dep_version = Some(ver);
                }
            }
        }
    }

    if let Some(build_obj) = obj.get("build").and_then(Value::as_object) {
        if out.electron_dep_version.is_some() || build_obj.get("electronFuses").is_some() {
            if let Some(fuses_val) = build_obj.get("electronFuses") {
                out.electron_config = Some(ElectronConfigAudit {
                    file: file_label.to_string(),
                    has_fuses_block: fuses_val.is_object(),
                    fuses: extract_electron_fuses_map(fuses_val),
                });
            } else {
                out.electron_config = Some(ElectronConfigAudit {
                    file: file_label.to_string(),
                    has_fuses_block: false,
                    fuses: std::collections::BTreeMap::new(),
                });
            }
        }
    }

    if out.electron_config.is_none() {
        if let Some(forge_obj) = obj
            .get("config")
            .and_then(|c| c.get("forge"))
            .and_then(Value::as_object)
        {
            let mut found_fuses = None;
            if let Some(plugins) = forge_obj.get("plugins").and_then(Value::as_array) {
                for plugin in plugins {
                    if let Some(arr) = plugin.as_array() {
                        if arr.len() >= 2 && arr[0].as_str() == Some("@electron-forge/plugin-fuses")
                        {
                            found_fuses = Some(extract_electron_fuses_map(&arr[1]));
                            break;
                        }
                    } else if let Some(pobj) = plugin.as_object() {
                        if pobj.get("name").and_then(Value::as_str)
                            == Some("@electron-forge/plugin-fuses")
                        {
                            let fuses = pobj
                                .get("config")
                                .map(extract_electron_fuses_map)
                                .unwrap_or_default();
                            found_fuses = Some(fuses);
                            break;
                        }
                    }
                }
            }
            out.electron_config = Some(match found_fuses {
                Some(fuses) => ElectronConfigAudit {
                    file: file_label.to_string(),
                    has_fuses_block: true,
                    fuses,
                },
                None => ElectronConfigAudit {
                    file: file_label.to_string(),
                    has_fuses_block: false,
                    fuses: std::collections::BTreeMap::new(),
                },
            });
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
        electron_dep_version: None,
        electron_config: None,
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

/// Parse pnpm-lock.yaml v6/v9 `packages:` entries into ComponentRecords without full YAML AST overhead.
pub fn parse_pnpm_lock_yaml(bytes: &[u8], file_label: &str) -> Vec<ComponentRecord> {
    let text = String::from_utf8_lossy(bytes);
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut in_packages = false;
    for raw_line in text.lines() {
        if raw_line.trim().is_empty() || raw_line.trim_start().starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start().len();
        let trimmed = raw_line.trim();
        if indent == 0 {
            in_packages = trimmed == "packages:";
            continue;
        }
        if !in_packages || indent != 2 || !trimmed.ends_with(':') {
            continue;
        }
        let key = trimmed.trim_end_matches(':').trim_matches(['\'', '"']);
        // v6 uses `/pkg@1.2.3` or `/@scope/pkg@1.2.3`; v9 uses `pkg@1.2.3` or `@scope/pkg@1.2.3`.
        let key = key.trim_start_matches('/');
        // Strip peer-dep suffix like `(react@19.0.0)`
        let base = key.split('(').next().unwrap_or(key).trim();
        let Some((name, ver)) = base.rsplit_once('@') else {
            continue;
        };
        if name.is_empty()
            || ver.is_empty()
            || !ver
                .chars()
                .next()
                .map(|c| c.is_ascii_digit())
                .unwrap_or(false)
        {
            continue;
        }
        if !seen.insert((name.to_string(), ver.to_string())) {
            continue;
        }
        out.push(ComponentRecord {
            purl: Some(npm_purl(name, Some(ver))),
            name: name.to_string(),
            version: Some(ver.to_string()),
            source: "lockfile".to_string(),
            license: None,
            file: file_label.to_string(),
            sha256: None,
            confidence: Confidence::High,
        });
        if out.len() >= 5_000 {
            break;
        }
    }
    out
}

/// Parse yarn.lock (classic v1 and berry YAML) resolved package names and versions.
pub fn parse_yarn_lock(bytes: &[u8], file_label: &str) -> Vec<ComponentRecord> {
    let text = String::from_utf8_lossy(bytes);
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut cur_name: Option<String> = None;

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !raw_line.starts_with(' ') && !raw_line.starts_with('\t') && trimmed.ends_with(':') {
            let header = trimmed.trim_end_matches(':');
            // Skip metadata header `__metadata:` in yarn berry.
            if header == "__metadata" {
                cur_name = None;
                continue;
            }
            let first = header
                .split(',')
                .next()
                .unwrap_or(header)
                .trim()
                .trim_matches('"');
            // Handle yarn berry `pkg@npm:^1.0.0` or classic `pkg@^1.0.0` or `@scope/pkg@^1.0.0`.
            let name = if let Some(rest) = first.strip_prefix('@') {
                rest.find('@').map(|idx| format!("@{}", &rest[..idx]))
            } else {
                first.find('@').map(|idx| first[..idx].to_string())
            };
            cur_name = name.filter(|n| !n.is_empty());
            continue;
        }
        if let Some(name) = cur_name.clone() {
            let ver_opt = trimmed
                .strip_prefix("version:")
                .or_else(|| trimmed.strip_prefix("version "))
                .map(|v| v.trim().trim_matches(['"', '\'']));
            if let Some(ver) = ver_opt {
                if !ver.is_empty()
                    && ver
                        .chars()
                        .next()
                        .map(|c| c.is_ascii_digit())
                        .unwrap_or(false)
                    && seen.insert((name.clone(), ver.to_string()))
                {
                    out.push(ComponentRecord {
                        purl: Some(npm_purl(&name, Some(ver))),
                        name,
                        version: Some(ver.to_string()),
                        source: "lockfile".to_string(),
                        license: None,
                        file: file_label.to_string(),
                        sha256: None,
                        confidence: Confidence::High,
                    });
                    if out.len() >= 5_000 {
                        break;
                    }
                }
                cur_name = None;
            }
        }
    }
    out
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pnpm_v9_and_yarn_lockfiles() {
        let pnpm = br#"lockfileVersion: '9.0'
packages:
  next@15.5.6:
    resolution: {integrity: sha512-abc}
  '@scope/pkg@2.1.0(react@19.0.0)':
    resolution: {integrity: sha512-def}
  /lodash@4.17.19:
    resolution: {integrity: sha512-ghi}
snapshots:
  next@15.5.6: {}
"#;
        let comps = parse_pnpm_lock_yaml(pnpm, "pnpm-lock.yaml");
        assert_eq!(comps.len(), 3);
        assert!(comps
            .iter()
            .any(|c| c.name == "next" && c.version.as_deref() == Some("15.5.6")));
        assert!(comps
            .iter()
            .any(|c| c.name == "@scope/pkg" && c.version.as_deref() == Some("2.1.0")));
        assert!(comps
            .iter()
            .any(|c| c.name == "lodash" && c.version.as_deref() == Some("4.17.19")));

        let yarn = br#"# yarn lockfile v1
"axios@^1.6.0", "axios@^1.6.2":
  version "1.6.0"

"@modelcontextprotocol/sdk@npm:^1.0.0":
  version: 1.24.0
"#;
        let ycomps = parse_yarn_lock(yarn, "yarn.lock");
        assert_eq!(ycomps.len(), 2);
        assert!(ycomps
            .iter()
            .any(|c| c.name == "axios" && c.version.as_deref() == Some("1.6.0")));
        assert!(ycomps.iter().any(
            |c| c.name == "@modelcontextprotocol/sdk" && c.version.as_deref() == Some("1.24.0")
        ));
    }

    #[test]
    fn parses_package_json_and_electron_builder_fuses() {
        let pkg = br#"{
            "name": "desktop-app",
            "devDependencies": { "electron": "^39.8.7" },
            "build": {
                "appId": "com.example.desktop",
                "electronFuses": {
                    "runAsNode": true,
                    "enableEmbeddedAsarIntegrityValidation": false
                }
            }
        }"#;
        let out = parse_package_json(pkg, "package.json").unwrap();
        assert_eq!(out.electron_dep_version.as_deref(), Some("39.8.7"));
        let cfg = out.electron_config.unwrap();
        assert!(cfg.has_fuses_block);
        assert_eq!(cfg.fuses.get("runasnode"), Some(&true));
        assert_eq!(
            cfg.fuses.get("enableembeddedasarintegrityvalidation"),
            Some(&false)
        );

        let yml_with = br#"
appId: com.example.app
electronFuses:
  runAsNode: false
  enableCookieEncryption: false
"#;
        let c1 = parse_electron_builder_config(yml_with, "electron-builder.yml").unwrap();
        assert!(c1.has_fuses_block);
        assert_eq!(c1.fuses.get("runasnode"), Some(&false));
        assert_eq!(c1.fuses.get("enablecookieencryption"), Some(&false));

        let yml_without = br#"
appId: com.example.app
productName: Example
"#;
        let c2 = parse_electron_builder_config(yml_without, "electron-builder.yml").unwrap();
        assert!(!c2.has_fuses_block);
        assert!(c2.fuses.is_empty());
    }

    #[test]
    fn parses_package_json_inline_forge_plugins() {
        let pkg_with = br#"{
            "name": "forge-app",
            "devDependencies": { "electron": "^40.1.0" },
            "config": {
                "forge": {
                    "plugins": [
                        {
                            "name": "@electron-forge/plugin-fuses",
                            "config": {
                                "runAsNode": true,
                                "onlyLoadAppFromAsar": false
                            }
                        }
                    ]
                }
            }
        }"#;
        let out = parse_package_json(pkg_with, "package.json").unwrap();
        let cfg = out.electron_config.unwrap();
        assert!(cfg.has_fuses_block);
        assert_eq!(cfg.fuses.get("runasnode"), Some(&true));
        assert_eq!(cfg.fuses.get("onlyloadappfromasar"), Some(&false));

        let pkg_tuple = br#"{
            "name": "forge-tuple",
            "config": {
                "forge": {
                    "plugins": [
                        ["@electron-forge/plugin-fuses", { "enableCookieEncryption": false }]
                    ]
                }
            }
        }"#;
        let cfg_t = parse_package_json(pkg_tuple, "package.json")
            .unwrap()
            .electron_config
            .unwrap();
        assert!(cfg_t.has_fuses_block);
        assert_eq!(cfg_t.fuses.get("enablecookieencryption"), Some(&false));

        let pkg_without = br#"{
            "name": "forge-bare",
            "config": { "forge": { "plugins": [] } }
        }"#;
        let cfg_w = parse_package_json(pkg_without, "package.json")
            .unwrap()
            .electron_config
            .unwrap();
        assert!(!cfg_w.has_fuses_block);
    }
}
