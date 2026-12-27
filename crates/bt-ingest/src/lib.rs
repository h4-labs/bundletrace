pub mod asar;
pub mod crx;
pub mod electron_bin;
pub mod manifest;
pub mod native;
pub mod sourcemap;

pub use asar::{build_synthetic_asar, read_asar_bytes, should_keep_file, AsarEntry, AsarError};
pub use crx::{read_zip_or_crx_bytes, strip_crx_header, ArchiveError};
pub use electron_bin::{
    audit_electron_binary_files, compute_fuse_grade, inspect_binary_signing_bytes,
    inspect_binary_signing_file, is_executable_magic, is_vulnerable_cve_2026_70597,
    scan_electron_fuses_bytes, scan_electron_fuses_file, ELECTRON_FUSE_SENTINEL,
};
pub use manifest::{
    audit_npmrc, audit_package_lock_json, audit_pnpm_lock_yaml, audit_yarn_lock, audit_yarnrc_yml,
    parse_browser_manifest, parse_electron_builder_config, parse_package_json,
    parse_package_lock_json, parse_pnpm_lock_yaml, parse_yarn_lock, ElectronConfigAudit,
    LockfileAuditOutput,
};
pub use native::{inspect_native_binary, is_native_binary_path, NativeBinaryInfo};
pub use sourcemap::{parse_sourcemap, SourceMapInfo};

use bt_core::redact::sha256_hex;
use bt_core::{
    ArtifactKind, ComponentRecord, ElectronBinaryAudit, ExtensionMetadata, Finding, ScanLimits,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use thiserror::Error;
use walkdir::WalkDir;

#[derive(Debug, Error)]
pub enum IngestError {
    #[error("path does not exist: {0}")]
    NotFound(String),
    #[error("IO error reading '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("file exceeds limit ({limit} bytes): {path}")]
    TooLarge { path: String, limit: u64 },
    #[error(transparent)]
    Asar(#[from] AsarError),
    #[error(transparent)]
    Archive(#[from] ArchiveError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestFileKind {
    Js,
    SourceMap,
    Json,
    Html,
}

#[derive(Debug, Clone)]
pub struct IngestedFile {
    pub path: String,
    pub kind: IngestFileKind,
    pub bytes: Vec<u8>,
}

#[derive(Debug)]
pub struct IngestedBundle {
    pub target: String,
    pub artifact_kind: ArtifactKind,
    pub target_digest_sha256: String,
    pub files: Vec<IngestedFile>,
    pub components: Vec<ComponentRecord>,
    pub findings: Vec<Finding>,
    pub extension: Option<ExtensionMetadata>,
    pub lifecycle_scripts: Vec<(String, String, String)>,
    pub native_binaries: Vec<NativeBinaryInfo>,
    pub electron_binary: Option<ElectronBinaryAudit>,
    pub electron_dep_versions: Vec<(String, String)>,
    pub electron_configs: Vec<ElectronConfigAudit>,
    pub warnings: Vec<String>,
    pub files_skipped: usize,
    pub bytes_scanned: u64,
    pub truncated: bool,
}

pub fn classify_file_kind(path: &str) -> Option<IngestFileKind> {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".map") {
        Some(IngestFileKind::SourceMap)
    } else if lower.ends_with(".js")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
        || lower.ends_with(".ts")
        || lower.ends_with(".mts")
        || lower.ends_with(".cts")
        || lower.ends_with(".jsx")
        || lower.ends_with(".tsx")
    {
        Some(IngestFileKind::Js)
    } else if lower.ends_with(".json")
        || lower.ends_with("pnpm-lock.yaml")
        || lower.ends_with("yarn.lock")
        || lower.ends_with(".npmrc")
        || lower.ends_with(".yarnrc.yml")
        || lower.ends_with(".yarnrc.yaml")
        || lower.ends_with("electron-builder.yml")
        || lower.ends_with("electron-builder.yaml")
    {
        Some(IngestFileKind::Json)
    } else if lower.ends_with(".html") || lower.ends_with(".htm") {
        Some(IngestFileKind::Html)
    } else {
        None
    }
}

pub fn ingest_path(path: &Path, limits: &ScanLimits) -> Result<IngestedBundle, IngestError> {
    if !path.exists() {
        return Err(IngestError::NotFound(path.display().to_string()));
    }
    let label = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_string)
        .unwrap_or_else(|| path.display().to_string());

    if path.is_file() {
        let meta = fs::metadata(path).map_err(|e| IngestError::Io {
            path: path.display().to_string(),
            source: e,
        })?;
        if meta.len() > limits.max_total_bytes {
            return Err(IngestError::TooLarge {
                path: path.display().to_string(),
                limit: limits.max_total_bytes,
            });
        }
        let bytes = fs::read(path).map_err(|e| IngestError::Io {
            path: path.display().to_string(),
            source: e,
        })?;
        let digest = sha256_hex(&bytes);
        let lower = label.to_ascii_lowercase();
        if lower.ends_with(".asar") {
            let res = read_asar_bytes(&bytes, limits)?;
            return Ok(finalize_entries(
                label,
                ArtifactKind::ElectronAsar,
                digest,
                res.entries,
                res.skipped,
                res.truncated,
                res.warnings,
                limits,
            ));
        }
        if lower.ends_with(".vsix") {
            let res = read_zip_or_crx_bytes(&bytes, limits)?;
            return Ok(finalize_entries(
                label,
                ArtifactKind::VsixExtension,
                digest,
                res.entries,
                res.skipped,
                res.truncated,
                res.warnings,
                limits,
            ));
        }
        if lower.ends_with(".crx") {
            let res = read_zip_or_crx_bytes(&bytes, limits)?;
            return Ok(finalize_entries(
                label,
                ArtifactKind::CrxExtension,
                digest,
                res.entries,
                res.skipped,
                res.truncated,
                res.warnings,
                limits,
            ));
        }
        if lower.ends_with(".zip") {
            let res = read_zip_or_crx_bytes(&bytes, limits)?;
            return Ok(finalize_entries(
                label,
                ArtifactKind::Mixed,
                digest,
                res.entries,
                res.skipped,
                res.truncated,
                res.warnings,
                limits,
            ));
        }
        if is_executable_magic(&bytes) {
            let eb = audit_electron_binary_files(path, None).ok();
            let mut bundle = finalize_entries(
                label,
                ArtifactKind::ElectronAsar,
                digest,
                Vec::new(),
                0,
                false,
                Vec::new(),
                limits,
            );
            bundle.electron_binary = eb;
            bundle.bytes_scanned = meta.len();
            return Ok(bundle);
        }
        let entry = AsarEntry {
            path: label.clone(),
            bytes,
        };
        return Ok(finalize_entries(
            label,
            ArtifactKind::WebBundle,
            digest,
            vec![entry],
            0,
            false,
            Vec::new(),
            limits,
        ));
    }

    // Directory walk: skip .git / node_modules, auto-detect nested app.asar.
    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    let mut skipped = 0usize;
    let mut truncated = false;
    let mut total_bytes = 0u64;
    let mut hasher = Sha256::new();
    let mut found_asar = false;
    let mut candidate_exes: Vec<(std::path::PathBuf, u64, String)> = Vec::new();
    let mut electron_fw: Option<std::path::PathBuf> = None;
    let mut macos_main_exec: Option<std::path::PathBuf> = None;

    let walker = WalkDir::new(path)
        .follow_links(false)
        .max_depth(limits.max_depth)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            name != ".git" && name != "node_modules"
        });

    for dent in walker {
        let Ok(entry) = dent else {
            skipped += 1;
            continue;
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(path)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .replace('\\', "/");
        if rel.to_ascii_lowercase().ends_with("app.asar") && !found_asar {
            if let Ok(asar_bytes) = fs::read(entry.path()) {
                if asar_bytes.len() as u64 <= limits.max_total_bytes {
                    if let Ok(res) = read_asar_bytes(&asar_bytes, limits) {
                        found_asar = true;
                        hasher.update(rel.as_bytes());
                        hasher.update(&asar_bytes);
                        skipped += res.skipped;
                        truncated |= res.truncated;
                        warnings.extend(res.warnings);
                        for ae in res.entries {
                            total_bytes = total_bytes.saturating_add(ae.bytes.len() as u64);
                            entries.push(AsarEntry {
                                path: format!("{rel}!/{}", ae.path),
                                bytes: ae.bytes,
                            });
                        }
                        continue;
                    }
                }
            }
        }
        let rel_lower = rel.to_ascii_lowercase();
        if rel_lower.ends_with("electron framework.framework/electron framework")
            || rel_lower.ends_with("electron framework.framework/versions/a/electron framework")
            || rel_lower
                .ends_with("electron framework.framework/versions/current/electron framework")
        {
            electron_fw = Some(entry.path().to_path_buf());
        } else if rel_lower.contains(".app/contents/macos/")
            && !rel_lower.contains("helper")
            && macos_main_exec.is_none()
        {
            macos_main_exec = Some(entry.path().to_path_buf());
        } else if rel_lower.ends_with(".exe") && !rel_lower.contains("uninstall") {
            if let Ok(m) = entry.metadata() {
                candidate_exes.push((entry.path().to_path_buf(), m.len(), rel.clone()));
            }
        } else if !rel.contains('.') {
            if let Ok(m) = entry.metadata() {
                if m.len() >= 1024 {
                    if let Ok(mut f) = fs::File::open(entry.path()) {
                        use std::io::Read;
                        let mut head = [0u8; 4];
                        if f.read_exact(&mut head).is_ok() && is_executable_magic(&head) {
                            candidate_exes.push((entry.path().to_path_buf(), m.len(), rel.clone()));
                        }
                    }
                }
            }
        }
        if !should_keep_file(&rel) {
            skipped += 1;
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            skipped += 1;
            continue;
        };
        if meta.len() > limits.max_file_bytes as u64 {
            skipped += 1;
            warnings.push(format!("skipped oversized file: {rel}"));
            continue;
        }
        if total_bytes.saturating_add(meta.len()) > limits.max_total_bytes {
            truncated = true;
            warnings.push("directory max_total_bytes limit reached".to_string());
            break;
        }
        if entries.len() >= limits.max_files {
            truncated = true;
            warnings.push("directory max_files limit reached".to_string());
            break;
        }
        let Ok(bytes) = fs::read(entry.path()) else {
            skipped += 1;
            continue;
        };
        hasher.update(rel.as_bytes());
        hasher.update(&bytes);
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
        entries.push(AsarEntry { path: rel, bytes });
    }

    let kind = if found_asar {
        ArtifactKind::ElectronAsar
    } else {
        ArtifactKind::WebBundle
    };
    let digest = hex::encode(hasher.finalize());
    let mut bundle = finalize_entries(
        label, kind, digest, entries, skipped, truncated, warnings, limits,
    );
    // Attach Layer-1 Electron binary audit (fuses + signing) when scanning an Electron app directory.
    if let Some(fw) = electron_fw {
        if let Ok(eb) = audit_electron_binary_files(&fw, macos_main_exec.as_deref()) {
            if eb.fuses.found || eb.signing.format != "unknown" {
                bundle.electron_binary = Some(eb);
            }
        }
    } else if found_asar || !candidate_exes.is_empty() {
        candidate_exes.sort_by_key(|a| std::cmp::Reverse(a.1));
        for (exe_path, _sz, _rel) in candidate_exes.into_iter().take(3) {
            if let Ok(eb) = audit_electron_binary_files(&exe_path, None) {
                if eb.fuses.found {
                    bundle.electron_binary = Some(eb);
                    break;
                }
            }
        }
    }
    Ok(bundle)
}

#[allow(clippy::too_many_arguments)]
pub fn finalize_entries(
    target: String,
    mut artifact_kind: ArtifactKind,
    digest: String,
    raw_entries: Vec<AsarEntry>,
    files_skipped: usize,
    truncated: bool,
    mut warnings: Vec<String>,
    limits: &ScanLimits,
) -> IngestedBundle {
    let mut files = Vec::new();
    let mut components = Vec::new();
    let mut findings = Vec::new();
    let mut extension: Option<ExtensionMetadata> = None;
    let mut lifecycle_scripts = Vec::new();
    let mut native_binaries = Vec::new();
    let mut electron_dep_versions = Vec::new();
    let mut electron_configs = Vec::new();
    let mut bytes_scanned = 0u64;

    for e in raw_entries {
        bytes_scanned = bytes_scanned.saturating_add(e.bytes.len() as u64);
        if is_native_binary_path(&e.path) {
            let info = inspect_native_binary(&e.path, &e.bytes);
            components.push(info.to_component());
            native_binaries.push(info);
            continue;
        }
        let Some(kind) = classify_file_kind(&e.path) else {
            continue;
        };
        let fname = e
            .path
            .rsplit(['/', '!'])
            .next()
            .unwrap_or(&e.path)
            .to_ascii_lowercase();
        match kind {
            IngestFileKind::Json => {
                if fname == "package.json" {
                    if let Some(m) = parse_package_json(&e.bytes, &e.path) {
                        components.extend(m.components);
                        findings.extend(m.findings);
                        if let Some(ev) = m.electron_dep_version {
                            electron_dep_versions.push((e.path.clone(), ev));
                        }
                        if let Some(ec) = m.electron_config {
                            electron_configs.push(ec);
                        }
                        for (hook, cmd) in m.lifecycle_scripts {
                            lifecycle_scripts.push((e.path.clone(), hook, cmd));
                        }
                        if m.is_vscode_ext && extension.is_none() {
                            extension = m.extension;
                            if artifact_kind == ArtifactKind::WebBundle {
                                artifact_kind = ArtifactKind::VsixExtension;
                            }
                        }
                    }
                } else if fname == "electron-builder.yml"
                    || fname == "electron-builder.yaml"
                    || fname == "electron-builder.json"
                {
                    if let Some(ec) = parse_electron_builder_config(&e.bytes, &e.path) {
                        electron_configs.push(ec);
                    }
                } else if fname == "package-lock.json" {
                    let res = audit_package_lock_json(&e.bytes, &e.path);
                    components.extend(res.components);
                    findings.extend(res.findings);
                } else if fname == "pnpm-lock.yaml" {
                    let res = audit_pnpm_lock_yaml(&e.bytes, &e.path);
                    components.extend(res.components);
                    findings.extend(res.findings);
                } else if fname == "yarn.lock" {
                    let res = audit_yarn_lock(&e.bytes, &e.path);
                    components.extend(res.components);
                    findings.extend(res.findings);
                } else if fname == ".npmrc" {
                    findings.extend(audit_npmrc(&e.bytes, &e.path));
                } else if fname == ".yarnrc.yml" || fname == ".yarnrc.yaml" {
                    findings.extend(audit_yarnrc_yml(&e.bytes, &e.path));
                } else if fname == "manifest.json" {
                    if let Some(m) = parse_browser_manifest(&e.bytes, &e.path) {
                        if extension.is_none() {
                            extension = m.extension;
                            if artifact_kind == ArtifactKind::WebBundle {
                                artifact_kind = ArtifactKind::CrxExtension;
                            }
                        }
                    }
                }
                files.push(IngestedFile {
                    path: e.path,
                    kind,
                    bytes: e.bytes,
                });
            }
            IngestFileKind::SourceMap => {
                if let Some(info) = parse_sourcemap(&e.bytes, &e.path, limits) {
                    components.extend(info.components);
                    for (vpath, src_text) in info.embedded_sources {
                        if files.len() < limits.max_files {
                            files.push(IngestedFile {
                                path: vpath,
                                kind: IngestFileKind::Js,
                                bytes: src_text.into_bytes(),
                            });
                        }
                    }
                    if info.has_sources_content {
                        warnings.push(format!("sourcemap exposes sourcesContent: {}", e.path));
                    }
                }
                files.push(IngestedFile {
                    path: e.path,
                    kind,
                    bytes: e.bytes,
                });
            }
            IngestFileKind::Js | IngestFileKind::Html => {
                files.push(IngestedFile {
                    path: e.path,
                    kind,
                    bytes: e.bytes,
                });
            }
        }
    }

    IngestedBundle {
        target,
        artifact_kind,
        target_digest_sha256: digest,
        files,
        components,
        findings,
        extension,
        lifecycle_scripts,
        native_binaries,
        electron_binary: None,
        electron_dep_versions,
        electron_configs,
        warnings,
        files_skipped,
        bytes_scanned,
        truncated,
    }
}
