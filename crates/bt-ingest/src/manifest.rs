use bt_core::redact::{scrub_text, sha256_hex, truncate_safe};
use bt_core::{ComponentRecord, Confidence, ExtensionMetadata, Finding, Severity};
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Debug, Clone, Default)]
pub struct ElectronConfigAudit {
    pub file: String,
    pub has_fuses_block: bool,
    pub fuses: std::collections::BTreeMap<String, bool>,
}

#[derive(Debug, Default)]
pub struct LockfileAuditOutput {
    pub components: Vec<ComponentRecord>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Default)]
pub struct ManifestParseOutput {
    pub components: Vec<ComponentRecord>,
    pub findings: Vec<Finding>,
    pub extension: Option<ExtensionMetadata>,
    pub lifecycle_scripts: Vec<(String, String)>,
    pub electron_dep_version: Option<String>,
    pub electron_config: Option<ElectronConfigAudit>,
    pub is_vscode_ext: bool,
    pub is_browser_ext: bool,
}

#[allow(clippy::too_many_arguments)]
fn make_supply_finding(
    rule_id: &str,
    title: &str,
    severity: Severity,
    confidence: Confidence,
    cwe: &str,
    file: &str,
    snippet: String,
    message: String,
    remediation: &str,
) -> Finding {
    let safe_snip = truncate_safe(&scrub_text(&snippet), 160);
    let fp = sha256_hex(format!("{rule_id}|{file}|{safe_snip}").as_bytes());
    Finding {
        id: format!("{rule_id}-{}", &fp[..10]),
        rule_id: rule_id.to_string(),
        title: title.to_string(),
        severity,
        confidence,
        category: "supply-chain".to_string(),
        cwe: Some(cwe.to_string()),
        owasp_api: None,
        file: file.to_string(),
        line: 1,
        col: 1,
        snippet: safe_snip,
        message,
        remediation: remediation.to_string(),
        taint_chain: None,
        fingerprint: fp,
    }
}

fn is_standard_npm_registry_host(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.starts_with("https://registry.npmjs.org/")
        || lower.starts_with("https://registry.yarnpkg.com/")
        || lower.starts_with("https://npm.pkg.github.com/")
}

fn audit_resolved_spec(
    file_label: &str,
    pkg_name: &str,
    resolved: &str,
    out: &mut Vec<Finding>,
    seen_specs: &mut BTreeSet<String>,
) {
    let r = resolved.trim();
    if r.is_empty() {
        return;
    }
    let lower = r.to_ascii_lowercase();
    if lower.starts_with("http://") {
        let key = format!("http|{pkg_name}");
        if seen_specs.insert(key) {
            out.push(make_supply_finding(
                "BT-LOCK-002",
                "Lockfile resolves package over plaintext HTTP",
                Severity::High,
                Confidence::High,
                "CWE-319",
                file_label,
                format!("{pkg_name} -> {r}"),
                format!("Dependency '{pkg_name}' uses an unencrypted HTTP download URL."),
                "Pin resolution URLs to HTTPS registry tarballs with SHA-512 integrity hashes.",
            ));
        }
    } else if lower.starts_with("git+http://") || lower.starts_with("git://") {
        let key = format!("githttp|{pkg_name}");
        if seen_specs.insert(key) {
            out.push(make_supply_finding(
                "BT-LOCK-002",
                "Lockfile resolves package via unencrypted Git transport",
                Severity::High,
                Confidence::High,
                "CWE-319",
                file_label,
                format!("{pkg_name} -> {r}"),
                format!("Dependency '{pkg_name}' resolves over plaintext Git transport."),
                "Replace with a pinned HTTPS registry release or commit-SHA git+https URL.",
            ));
        }
    } else if (lower.starts_with("git+https://")
        || lower.starts_with("git+ssh://")
        || lower.starts_with("github:"))
        && !r
            .rsplit('#')
            .next()
            .is_some_and(|frag| frag.len() == 40 && frag.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        let key = format!("gitunpin|{pkg_name}");
        if seen_specs.insert(key) {
            out.push(make_supply_finding(
                "BT-LOCK-002",
                "Git dependency is not pinned to a 40-char commit SHA",
                Severity::Medium,
                Confidence::High,
                "CWE-829",
                file_label,
                format!("{pkg_name} -> {r}"),
                format!("Dependency '{pkg_name}' references a mutable Git branch or tag."),
                "Pin the Git reference to a full 40-character immutable commit SHA.",
            ));
        }
    } else if lower.starts_with("https://")
        && !is_standard_npm_registry_host(&lower)
        && (lower.ends_with(".tgz") || lower.ends_with(".tar.gz"))
    {
        let key = format!("exttgz|{pkg_name}");
        if seen_specs.insert(key) {
            out.push(make_supply_finding(
                "BT-LOCK-002",
                "Package resolved from non-standard external tarball URL",
                Severity::Low,
                Confidence::Heuristic,
                "CWE-829",
                file_label,
                format!("{pkg_name} -> {r}"),
                format!("Dependency '{pkg_name}' downloads a tarball outside standard npm/yarn/GitHub registries."),
                "Confirm the registry origin is expected and verify provenance/integrity checksums.",
            ));
        }
    }
}

fn audit_integrity_hash(
    file_label: &str,
    pkg_name: &str,
    resolved: Option<&str>,
    integrity: Option<&str>,
    out: &mut Vec<Finding>,
    count_missing: &mut usize,
) {
    // Skip local workspace/file/link entries that legitimately lack remote integrity hashes.
    if let Some(r) = resolved {
        let rl = r.to_ascii_lowercase();
        if rl.starts_with("file:") || rl.starts_with("link:") || rl.starts_with("workspace:") {
            return;
        }
    }
    match integrity.map(str::trim).filter(|s| !s.is_empty()) {
        None => {
            if *count_missing < 10 {
                *count_missing += 1;
                out.push(make_supply_finding(
                    "BT-LOCK-001",
                    "Lockfile entry omits package integrity hash",
                    Severity::Medium,
                    Confidence::High,
                    "CWE-354",
                    file_label,
                    format!("{pkg_name}: integrity missing"),
                    format!("Resolved dependency '{pkg_name}' has no SHA-512 integrity digest in the lockfile."),
                    "Regenerate the lockfile with modern npm/pnpm/yarn so every remote package records sha512 integrity.",
                ));
            }
        }
        Some(h) if h.starts_with("sha1-") => {
            out.push(make_supply_finding(
                "BT-LOCK-001",
                "Lockfile entry uses weak SHA-1 integrity hash",
                Severity::Medium,
                Confidence::High,
                "CWE-328",
                file_label,
                format!("{pkg_name}: sha1-..."),
                format!("Dependency '{pkg_name}' relies on deprecated SHA-1 integrity instead of SHA-512."),
                "Refresh the lockfile to upgrade package digests to sha512.",
            ));
        }
        _ => {}
    }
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
            integrity: None,
            resolved: None,
            has_install_script: false,
            confidence: Confidence::High,
        });
    }

    let mut seen_specs = BTreeSet::new();
    for section in ["dependencies", "optionalDependencies"] {
        if let Some(deps) = obj.get(section).and_then(Value::as_object) {
            for (k, v) in deps.iter().take(1_000) {
                let raw_spec = v.as_str().unwrap_or("");
                let spec_trimmed = raw_spec.trim();
                if matches!(spec_trimmed, "*" | "latest" | "next" | "") && !raw_spec.is_empty() {
                    out.findings.push(make_supply_finding(
                        "BT-LOCK-002",
                        "Manifest uses mutable floating dependency specifier",
                        Severity::Medium,
                        Confidence::High,
                        "CWE-829",
                        file_label,
                        format!("{k}: \"{spec_trimmed}\""),
                        format!("Dependency '{k}' floats on '{spec_trimmed}' instead of a pinned semver range."),
                        "Pin dependencies to exact versions or bounded ranges committed with a lockfile.",
                    ));
                } else if spec_trimmed.starts_with("http://")
                    || spec_trimmed.starts_with("https://")
                    || spec_trimmed.starts_with("git+")
                    || spec_trimmed.starts_with("git://")
                {
                    audit_resolved_spec(
                        file_label,
                        k,
                        spec_trimmed,
                        &mut out.findings,
                        &mut seen_specs,
                    );
                }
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
                    integrity: None,
                    resolved: None,
                    has_install_script: false,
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
        for hook in [
            "preinstall",
            "install",
            "postinstall",
            "prepare",
            "preuninstall",
            "postuninstall",
            "prepack",
            "prepublishOnly",
        ] {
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
    audit_package_lock_json(bytes, file_label).components
}

pub fn audit_package_lock_json(bytes: &[u8], file_label: &str) -> LockfileAuditOutput {
    let Ok(val) = serde_json::from_slice::<Value>(bytes) else {
        return LockfileAuditOutput::default();
    };
    let mut out = LockfileAuditOutput::default();
    let mut seen_specs = BTreeSet::new();
    let mut registries: BTreeSet<String> = BTreeSet::new();
    let mut missing_integrity = 0usize;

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
            let integrity = meta
                .get("integrity")
                .and_then(Value::as_str)
                .map(str::to_string);
            let resolved = meta
                .get("resolved")
                .and_then(Value::as_str)
                .map(str::to_string);
            let has_install_script = meta
                .get("hasInstallScript")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            if let Some(ref res_url) = resolved {
                audit_resolved_spec(
                    file_label,
                    name_part,
                    res_url,
                    &mut out.findings,
                    &mut seen_specs,
                );
                if let Some(host) = res_url
                    .split("://")
                    .nth(1)
                    .and_then(|s| s.split('/').next())
                {
                    registries.insert(host.to_ascii_lowercase());
                }
            }
            if resolved.is_some() || meta.get("link").and_then(Value::as_bool) != Some(true) {
                audit_integrity_hash(
                    file_label,
                    name_part,
                    resolved.as_deref(),
                    integrity.as_deref(),
                    &mut out.findings,
                    &mut missing_integrity,
                );
            }
            if has_install_script {
                out.findings.push(make_supply_finding(
                    "BT-SC-SCRIPT-001",
                    "Locked dependency declares an install lifecycle script",
                    Severity::Info,
                    Confidence::High,
                    "CWE-506",
                    file_label,
                    format!("{name_part}@{} (hasInstallScript=true)", ver.as_deref().unwrap_or("?")),
                    format!("Package '{name_part}' executes code during npm install; verify it is expected or enable ignore-scripts."),
                    "Audit install scripts and configure ignore-scripts=true with explicit allowlists where possible.",
                ));
            }
            out.components.push(ComponentRecord {
                purl: Some(npm_purl(name_part, ver.as_deref())),
                name: name_part.to_string(),
                version: ver,
                source: "lockfile".to_string(),
                license: lic,
                file: file_label.to_string(),
                sha256: None,
                integrity,
                resolved,
                has_install_script,
                confidence: Confidence::High,
            });
        }
    }

    if registries.len() > 1 {
        let list: Vec<String> = registries.into_iter().take(6).collect();
        out.findings.push(make_supply_finding(
            "BT-LOCK-003",
            "Lockfile mixes multiple package registries (registry drift / confusion risk)",
            Severity::Medium,
            Confidence::Heuristic,
            "CWE-427",
            file_label,
            format!("registries={}", list.join(",")),
            format!("Lockfile resolves npm packages from {} distinct hosts; mixed registries raise dependency-confusion risk.", list.len()),
            "Pin scoped namespaces explicitly in .npmrc and keep private and public packages on separate scoped registries.",
        ));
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
        findings: Vec::new(),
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
    audit_pnpm_lock_yaml(bytes, file_label).components
}

pub fn audit_pnpm_lock_yaml(bytes: &[u8], file_label: &str) -> LockfileAuditOutput {
    let text = String::from_utf8_lossy(bytes);
    let mut out = LockfileAuditOutput::default();
    let mut seen = BTreeSet::new();
    let mut seen_specs = BTreeSet::new();
    let mut missing_integrity = 0usize;
    let mut in_packages = false;
    let mut cur_idx: Option<usize> = None;

    for raw_line in text.lines() {
        if raw_line.trim().is_empty() || raw_line.trim_start().starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start().len();
        let trimmed = raw_line.trim();
        if indent == 0 {
            if let Some(idx) = cur_idx.take() {
                let c = &out.components[idx];
                audit_integrity_hash(
                    file_label,
                    &c.name,
                    c.resolved.as_deref(),
                    c.integrity.as_deref(),
                    &mut out.findings,
                    &mut missing_integrity,
                );
            }
            in_packages = trimmed == "packages:";
            continue;
        }
        if !in_packages {
            continue;
        }
        if indent == 2 && trimmed.ends_with(':') {
            if let Some(idx) = cur_idx.take() {
                let c = &out.components[idx];
                audit_integrity_hash(
                    file_label,
                    &c.name,
                    c.resolved.as_deref(),
                    c.integrity.as_deref(),
                    &mut out.findings,
                    &mut missing_integrity,
                );
            }
            let key = trimmed.trim_end_matches(':').trim_matches(['\'', '"']);
            let key = key.trim_start_matches('/');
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
            if out.components.len() >= 5_000 {
                break;
            }
            let idx = out.components.len();
            out.components.push(ComponentRecord {
                purl: Some(npm_purl(name, Some(ver))),
                name: name.to_string(),
                version: Some(ver.to_string()),
                source: "lockfile".to_string(),
                license: None,
                file: file_label.to_string(),
                sha256: None,
                integrity: None,
                resolved: None,
                has_install_script: false,
                confidence: Confidence::High,
            });
            cur_idx = Some(idx);
            continue;
        }
        if let Some(idx) = cur_idx {
            if let Some(pos) = trimmed.find("integrity:") {
                let rest = trimmed[pos + "integrity:".len()..].trim();
                let val = rest
                    .split([',', '}'])
                    .next()
                    .unwrap_or(rest)
                    .trim()
                    .trim_matches(['\'', '"']);
                if !val.is_empty() {
                    out.components[idx].integrity = Some(val.to_string());
                }
            }
            if let Some(pos) = trimmed.find("tarball:") {
                let rest = trimmed[pos + "tarball:".len()..].trim();
                let val = rest
                    .split([',', '}'])
                    .next()
                    .unwrap_or(rest)
                    .trim()
                    .trim_matches(['\'', '"']);
                if !val.is_empty() {
                    let name = out.components[idx].name.clone();
                    audit_resolved_spec(file_label, &name, val, &mut out.findings, &mut seen_specs);
                    out.components[idx].resolved = Some(val.to_string());
                }
            }
            if trimmed.starts_with("requiresBuild:") && trimmed.ends_with("true") {
                out.components[idx].has_install_script = true;
            }
        }
    }
    if let Some(idx) = cur_idx.take() {
        let c = &out.components[idx];
        audit_integrity_hash(
            file_label,
            &c.name,
            c.resolved.as_deref(),
            c.integrity.as_deref(),
            &mut out.findings,
            &mut missing_integrity,
        );
    }
    out
}

/// Parse yarn.lock (classic v1 and berry YAML) resolved package names and versions.
pub fn parse_yarn_lock(bytes: &[u8], file_label: &str) -> Vec<ComponentRecord> {
    audit_yarn_lock(bytes, file_label).components
}

pub fn audit_yarn_lock(bytes: &[u8], file_label: &str) -> LockfileAuditOutput {
    let text = String::from_utf8_lossy(bytes);
    let mut out = LockfileAuditOutput::default();
    let mut seen = BTreeSet::new();
    let mut seen_specs = BTreeSet::new();
    let mut missing_integrity = 0usize;
    let mut cur_name: Option<String> = None;
    let mut cur_ver: Option<String> = None;
    let mut cur_res: Option<String> = None;
    let mut cur_int: Option<String> = None;

    let flush = |name: &mut Option<String>,
                 ver: &mut Option<String>,
                 res: &mut Option<String>,
                 intg: &mut Option<String>,
                 out: &mut LockfileAuditOutput,
                 seen: &mut BTreeSet<(String, String)>,
                 seen_specs: &mut BTreeSet<String>,
                 missing_integrity: &mut usize| {
        if let (Some(n), Some(v)) = (name.take(), ver.take()) {
            let r = res.take();
            let i = intg.take();
            if out.components.len() < 5_000 && seen.insert((n.clone(), v.clone())) {
                if let Some(ref res_url) = r {
                    audit_resolved_spec(file_label, &n, res_url, &mut out.findings, seen_specs);
                }
                audit_integrity_hash(
                    file_label,
                    &n,
                    r.as_deref(),
                    i.as_deref(),
                    &mut out.findings,
                    missing_integrity,
                );
                out.components.push(ComponentRecord {
                    purl: Some(npm_purl(&n, Some(&v))),
                    name: n,
                    version: Some(v),
                    source: "lockfile".to_string(),
                    license: None,
                    file: file_label.to_string(),
                    sha256: None,
                    integrity: i,
                    resolved: r,
                    has_install_script: false,
                    confidence: Confidence::High,
                });
            }
        } else {
            *name = None;
            *ver = None;
            *res = None;
            *intg = None;
        }
    };

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !raw_line.starts_with(' ') && !raw_line.starts_with('\t') && trimmed.ends_with(':') {
            flush(
                &mut cur_name,
                &mut cur_ver,
                &mut cur_res,
                &mut cur_int,
                &mut out,
                &mut seen,
                &mut seen_specs,
                &mut missing_integrity,
            );
            let header = trimmed.trim_end_matches(':');
            if header == "__metadata" {
                continue;
            }
            let first = header
                .split(',')
                .next()
                .unwrap_or(header)
                .trim()
                .trim_matches('"');
            let name = if let Some(rest) = first.strip_prefix('@') {
                rest.find('@').map(|idx| format!("@{}", &rest[..idx]))
            } else {
                first.find('@').map(|idx| first[..idx].to_string())
            };
            cur_name = name.filter(|n| !n.is_empty());
            continue;
        }
        if cur_name.is_some() {
            if let Some(v) = trimmed
                .strip_prefix("version:")
                .or_else(|| trimmed.strip_prefix("version "))
                .map(|v| v.trim().trim_matches(['"', '\'']))
            {
                if !v.is_empty()
                    && v.chars()
                        .next()
                        .map(|c| c.is_ascii_digit())
                        .unwrap_or(false)
                {
                    cur_ver = Some(v.to_string());
                }
            } else if let Some(r) = trimmed
                .strip_prefix("resolved:")
                .or_else(|| trimmed.strip_prefix("resolved "))
                .or_else(|| trimmed.strip_prefix("resolution:"))
                .map(|v| v.trim().trim_matches(['"', '\'']))
            {
                if !r.is_empty() {
                    cur_res = Some(r.to_string());
                }
            } else if let Some(h) = trimmed
                .strip_prefix("integrity:")
                .or_else(|| trimmed.strip_prefix("integrity "))
                .or_else(|| trimmed.strip_prefix("checksum:"))
                .map(|v| v.trim().trim_matches(['"', '\'']))
            {
                if !h.is_empty() {
                    cur_int = Some(h.to_string());
                }
            }
        }
    }
    flush(
        &mut cur_name,
        &mut cur_ver,
        &mut cur_res,
        &mut cur_int,
        &mut out,
        &mut seen,
        &mut seen_specs,
        &mut missing_integrity,
    );
    out
}

/// Audit `.npmrc` supply-chain hygiene: plaintext registry URLs, TLS bypass, hardcoded auth tokens,
/// script execution defaults, and release cooldown (`min-release-age`).
pub fn audit_npmrc(bytes: &[u8], file_label: &str) -> Vec<Finding> {
    let text = String::from_utf8_lossy(bytes);
    let mut out = Vec::new();
    let mut has_ignore_scripts = false;
    let mut has_min_release_age = false;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if let Some((k, v)) = line.split_once('=') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim();
            if kl.contains("registry") && vt.to_ascii_lowercase().starts_with("http://") {
                out.push(make_supply_finding(
                    "BT-NPMRC-001",
                    ".npmrc configures plaintext HTTP registry",
                    Severity::High,
                    Confidence::High,
                    "CWE-319",
                    file_label,
                    format!("{kl}={vt}"),
                    "Registry downloads over HTTP permit tampering and credential interception."
                        .to_string(),
                    "Use an HTTPS registry URL in .npmrc.",
                ));
            } else if kl == "strict-ssl" && vt.eq_ignore_ascii_case("false") {
                out.push(make_supply_finding(
                    "BT-NPMRC-002",
                    ".npmrc disables TLS certificate verification (strict-ssl=false)",
                    Severity::High,
                    Confidence::High,
                    "CWE-295",
                    file_label,
                    "strict-ssl=false".to_string(),
                    "Disabling strict-ssl exposes npm installs to TLS MITM attacks.".to_string(),
                    "Remove strict-ssl=false and configure proper CA certificates instead.",
                ));
            } else if (kl.contains(":_authtoken")
                || kl.contains(":_password")
                || kl.contains(":_auth"))
                && !vt.is_empty()
                && !(vt.starts_with("${") && vt.ends_with('}'))
            {
                out.push(make_supply_finding(
                    "BT-NPMRC-003",
                    "Hardcoded registry credential in .npmrc",
                    Severity::Critical,
                    Confidence::High,
                    "CWE-798",
                    file_label,
                    format!("{kl}=[redacted]"),
                    "Static registry authentication credential embedded in .npmrc (raw value redacted).".to_string(),
                    "Rotate the token and reference an environment variable such as ${NPM_TOKEN}.",
                ));
            } else if kl == "ignore-scripts" && vt.eq_ignore_ascii_case("true") {
                has_ignore_scripts = true;
            } else if kl == "min-release-age" || kl == "before" {
                has_min_release_age = true;
            }
        } else if lower == "strict-ssl=false" {
            // handled above
        }
    }

    if !has_ignore_scripts {
        out.push(make_supply_finding(
            "BT-NPMRC-004",
            ".npmrc does not set ignore-scripts=true",
            Severity::Low,
            Confidence::Heuristic,
            "CWE-506",
            file_label,
            "ignore-scripts unset".to_string(),
            "Dependency preinstall/postinstall scripts execute automatically during install."
                .to_string(),
            "Set ignore-scripts=true and run required build steps explicitly for vetted packages.",
        ));
    }
    if !has_min_release_age {
        out.push(make_supply_finding(
            "BT-NPMRC-005",
            ".npmrc omits dependency release cooldown (min-release-age)",
            Severity::Info,
            Confidence::Heuristic,
            "CWE-829",
            file_label,
            "min-release-age unset".to_string(),
            "Installing newly published package versions immediately increases exposure to compromised releases.".to_string(),
            "Consider configuring a release cooldown window (e.g. min-release-age) in CI and developer configs.",
        ));
    }
    out
}

/// Audit `.yarnrc.yml` supply-chain hygiene: scripts, SSL, unsafe HTTP whitelist, hardcoded tokens, and age gate.
pub fn audit_yarnrc_yml(bytes: &[u8], file_label: &str) -> Vec<Finding> {
    let text = String::from_utf8_lossy(bytes);
    let mut out = Vec::new();
    let mut has_age_gate = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("enablestrictssl:") && lower.ends_with("false") {
            out.push(make_supply_finding(
                "BT-NPMRC-002",
                ".yarnrc.yml disables TLS verification (enableStrictSsl: false)",
                Severity::High,
                Confidence::High,
                "CWE-295",
                file_label,
                "enableStrictSsl: false".to_string(),
                "Disabling enableStrictSsl exposes Yarn installs to TLS MITM attacks.".to_string(),
                "Remove enableStrictSsl: false and configure trusted CA certificates.",
            ));
        } else if lower.starts_with("enablescripts:") && lower.ends_with("true") {
            out.push(make_supply_finding(
                "BT-NPMRC-004",
                ".yarnrc.yml explicitly enables dependency lifecycle scripts",
                Severity::Low,
                Confidence::High,
                "CWE-506",
                file_label,
                "enableScripts: true".to_string(),
                "Yarn allows arbitrary install-time scripts across resolved packages.".to_string(),
                "Set enableScripts: false globally and allowlist required packages selectively.",
            ));
        } else if lower.starts_with("npmauthtoken:") {
            let val = line.split_once(':').map(|(_, v)| v.trim()).unwrap_or("");
            if !val.is_empty() && !val.contains("${") {
                out.push(make_supply_finding(
                    "BT-NPMRC-003",
                    "Hardcoded npmAuthToken in .yarnrc.yml",
                    Severity::Critical,
                    Confidence::High,
                    "CWE-798",
                    file_label,
                    "npmAuthToken: [redacted]".to_string(),
                    "Static registry token embedded in .yarnrc.yml (raw value redacted)."
                        .to_string(),
                    "Rotate the token and inject it via ${NPM_TOKEN} environment expansion.",
                ));
            }
        } else if lower.starts_with("unsafehttpwhitelist:") {
            out.push(make_supply_finding(
                "BT-NPMRC-001",
                ".yarnrc.yml declares unsafeHttpWhitelist",
                Severity::Medium,
                Confidence::High,
                "CWE-319",
                file_label,
                "unsafeHttpWhitelist present".to_string(),
                "Yarn permits unencrypted HTTP requests to whitelisted hosts.".to_string(),
                "Use HTTPS registries and remove unsafeHttpWhitelist entries.",
            ));
        } else if lower.starts_with("npmminimalagegate:") {
            has_age_gate = true;
        }
    }
    if !has_age_gate && !text.trim().is_empty() {
        out.push(make_supply_finding(
            "BT-NPMRC-005",
            ".yarnrc.yml omits npmMinimalAgeGate cooldown",
            Severity::Info,
            Confidence::Heuristic,
            "CWE-829",
            file_label,
            "npmMinimalAgeGate unset".to_string(),
            "No release-age cooldown configured for freshly published packages.".to_string(),
            "Configure npmMinimalAgeGate in .yarnrc.yml to mitigate freshly compromised releases.",
        ));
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

    #[test]
    fn audits_lockfile_integrity_specs_and_registry_configs() {
        let pkg_lock = br#"{
            "lockfileVersion": 3,
            "packages": {
                "node_modules/good": {
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/good/-/good-1.0.0.tgz",
                    "integrity": "sha512-abc=="
                },
                "node_modules/weak": {
                    "version": "2.0.0",
                    "resolved": "http://evil.example/weak-2.0.0.tgz",
                    "integrity": "sha1-deadbeef",
                    "hasInstallScript": true
                },
                "node_modules/unpinned": {
                    "version": "3.0.0",
                    "resolved": "git+https://github.com/org/repo.git#main"
                }
            }
        }"#;
        let res = audit_package_lock_json(pkg_lock, "package-lock.json");
        assert_eq!(res.components.len(), 3);
        let rules: BTreeSet<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(rules.contains("BT-LOCK-001"), "rules={rules:?}");
        assert!(rules.contains("BT-LOCK-002"), "rules={rules:?}");
        assert!(rules.contains("BT-LOCK-003"), "rules={rules:?}");
        assert!(rules.contains("BT-SC-SCRIPT-001"), "rules={rules:?}");

        let fake_tok = ["npm_", "supersecretTOKENvalue12345"].concat();
        let npmrc = format!(
            "registry=http://corp.local/npm/\nstrict-ssl=false\n//corp.local/npm/:_authToken={fake_tok}\n"
        );
        let nf = audit_npmrc(npmrc.as_bytes(), ".npmrc");
        let nrules: BTreeSet<&str> = nf.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(nrules.contains("BT-NPMRC-001"));
        assert!(nrules.contains("BT-NPMRC-002"));
        assert!(nrules.contains("BT-NPMRC-003"));
        assert!(nrules.contains("BT-NPMRC-004"));
        assert!(nrules.contains("BT-NPMRC-005"));
        let dumped = serde_json::to_string(&nf).unwrap();
        assert!(!dumped.contains(&fake_tok), "raw _authToken leaked!");

        let yarnrc =
            b"enableStrictSsl: false\nenableScripts: true\nnpmAuthToken: staticsecretvalue\n";
        let yf = audit_yarnrc_yml(yarnrc, ".yarnrc.yml");
        assert!(yf.iter().any(|f| f.rule_id == "BT-NPMRC-003"));
        assert!(!serde_json::to_string(&yf)
            .unwrap()
            .contains("staticsecretvalue"));
    }

    #[test]
    fn proptest_lockfiles_never_panic() {
        let mut runner = proptest::test_runner::TestRunner::default();
        runner
            .run(&".*", |s| {
                let _ = audit_pnpm_lock_yaml(s.as_bytes(), "pnpm-lock.yaml");
                let _ = audit_yarn_lock(s.as_bytes(), "yarn.lock");
                let _ = audit_npmrc(s.as_bytes(), ".npmrc");
                let _ = audit_yarnrc_yml(s.as_bytes(), ".yarnrc.yml");
                Ok(())
            })
            .unwrap();
    }
}
