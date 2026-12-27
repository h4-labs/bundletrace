use bt_core::redact::sha256_hex;
use bt_core::ScanLimits;
use serde_json::Value;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AsarError {
    #[error("ASAR archive too small ({len} bytes)")]
    TooSmall { len: usize },
    #[error("invalid ASAR pickle header: {0}")]
    InvalidHeader(&'static str),
    #[error("ASAR header exceeds max_asar_header_bytes ({limit} bytes)")]
    HeaderTooLarge { limit: usize },
    #[error("invalid ASAR header JSON: {0}")]
    InvalidJson(String),
}

#[derive(Debug, Clone)]
pub struct AsarEntry {
    pub path: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct AsarReadResult {
    pub entries: Vec<AsarEntry>,
    pub skipped: usize,
    pub truncated: bool,
    pub warnings: Vec<String>,
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn is_safe_rel_path(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

/// Decode an Electron ASAR archive safely in memory with strict bounds and traversal guards.
///
/// Header layout (Chromium Pickle):
/// - [0..4]  u32 LE = 4 (size pickle payload length)
/// - [4..8]  u32 LE = outer_size (bytes following offset 8 before file data starts)
/// - [8..12] u32 LE = inner_size (payload size inside inner pickle)
/// - [12..16] u32 LE = json_len
/// - [16..16+json_len] UTF-8 JSON directory tree
pub fn read_asar_bytes(bytes: &[u8], limits: &ScanLimits) -> Result<AsarReadResult, AsarError> {
    if bytes.len() < 16 {
        return Err(AsarError::TooSmall { len: bytes.len() });
    }
    let size_pickle_len = read_u32_le(bytes, 0).ok_or(AsarError::InvalidHeader("offset 0"))?;
    if size_pickle_len != 4 {
        return Err(AsarError::InvalidHeader("size pickle length != 4"));
    }
    let header_outer = read_u32_le(bytes, 4).ok_or(AsarError::InvalidHeader("offset 4"))? as usize;
    if header_outer < 8 {
        return Err(AsarError::InvalidHeader("outer header < 8"));
    }
    if header_outer > limits.max_asar_header_bytes {
        return Err(AsarError::HeaderTooLarge {
            limit: limits.max_asar_header_bytes,
        });
    }
    let data_base = 8usize
        .checked_add(header_outer)
        .ok_or(AsarError::InvalidHeader("data base overflow"))?;
    if data_base > bytes.len() {
        return Err(AsarError::InvalidHeader("header extends past EOF"));
    }
    let inner_payload = read_u32_le(bytes, 8).ok_or(AsarError::InvalidHeader("offset 8"))? as usize;
    let json_len = read_u32_le(bytes, 12).ok_or(AsarError::InvalidHeader("offset 12"))? as usize;
    if inner_payload > header_outer || json_len > inner_payload {
        return Err(AsarError::InvalidHeader("json_len exceeds pickle bounds"));
    }
    let json_end = 16usize
        .checked_add(json_len)
        .ok_or(AsarError::InvalidHeader("json end overflow"))?;
    if json_end > data_base {
        return Err(AsarError::InvalidHeader("json extends past data base"));
    }
    let json_bytes = &bytes[16..json_end];
    let root: Value =
        serde_json::from_slice(json_bytes).map_err(|e| AsarError::InvalidJson(e.to_string()))?;

    let mut out = AsarReadResult::default();
    let mut visited_entries = 0usize;
    let mut total_bytes = 0u64;

    walk_asar_node(
        &root,
        "",
        0,
        bytes,
        data_base,
        limits,
        &mut visited_entries,
        &mut total_bytes,
        &mut out,
    );
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn walk_asar_node(
    node: &Value,
    prefix: &str,
    depth: usize,
    raw: &[u8],
    data_base: usize,
    limits: &ScanLimits,
    visited: &mut usize,
    total_bytes: &mut u64,
    out: &mut AsarReadResult,
) {
    if depth > limits.max_depth {
        out.warnings
            .push("ASAR directory depth limit reached".to_string());
        out.truncated = true;
        return;
    }
    let Some(files) = node.get("files").and_then(Value::as_object) else {
        return;
    };
    for (name, meta) in files {
        if *visited >= limits.max_archive_entries {
            out.truncated = true;
            out.warnings
                .push("ASAR max_archive_entries limit reached".to_string());
            return;
        }
        *visited += 1;
        if !is_safe_rel_path(name) {
            out.skipped += 1;
            out.warnings
                .push(format!("skipped unsafe ASAR entry name: {name}"));
            continue;
        }
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if meta.get("link").is_some() {
            out.skipped += 1;
            continue;
        }
        if meta.get("files").is_some() {
            walk_asar_node(
                meta,
                &rel,
                depth + 1,
                raw,
                data_base,
                limits,
                visited,
                total_bytes,
                out,
            );
            continue;
        }
        if meta.get("unpacked").and_then(Value::as_bool) == Some(true) {
            out.skipped += 1;
            continue;
        }
        let Some(size_u64) = meta.get("size").and_then(Value::as_u64) else {
            out.skipped += 1;
            continue;
        };
        if size_u64 > limits.max_file_bytes as u64 {
            out.skipped += 1;
            continue;
        }
        let offset_opt = match meta.get("offset") {
            Some(Value::String(s)) => s.parse::<u64>().ok(),
            Some(Value::Number(n)) => n.as_u64(),
            _ => None,
        };
        let Some(rel_off) = offset_opt else {
            out.skipped += 1;
            continue;
        };
        let Ok(rel_off_usize) = usize::try_from(rel_off) else {
            out.skipped += 1;
            continue;
        };
        let Ok(size_usize) = usize::try_from(size_u64) else {
            out.skipped += 1;
            continue;
        };
        let Some(start) = data_base.checked_add(rel_off_usize) else {
            out.skipped += 1;
            continue;
        };
        let Some(end) = start.checked_add(size_usize) else {
            out.skipped += 1;
            continue;
        };
        if end > raw.len() {
            out.skipped += 1;
            out.warnings
                .push(format!("ASAR entry out of bounds: {rel}"));
            continue;
        }
        if !should_keep_file(&rel) {
            out.skipped += 1;
            continue;
        }
        if (*total_bytes).saturating_add(size_u64) > limits.max_total_bytes {
            out.truncated = true;
            out.warnings
                .push("ASAR max_total_bytes reached".to_string());
            return;
        }
        if out.entries.len() >= limits.max_files {
            out.truncated = true;
            out.warnings.push("ASAR max_files reached".to_string());
            return;
        }
        let slice = &raw[start..end];
        // Verify optional integrity hash if present in Electron >=22 ASAR headers.
        if let Some(expected_hash) = meta
            .get("integrity")
            .and_then(|i| i.get("hash"))
            .and_then(Value::as_str)
        {
            if meta
                .get("integrity")
                .and_then(|i| i.get("algorithm"))
                .and_then(Value::as_str)
                .map(|a| a.eq_ignore_ascii_case("SHA256"))
                .unwrap_or(false)
            {
                let actual = sha256_hex(slice);
                if !actual.eq_ignore_ascii_case(expected_hash) {
                    out.warnings
                        .push(format!("ASAR entry SHA-256 mismatch: {rel}"));
                }
            }
        }
        *total_bytes += size_u64;
        out.entries.push(AsarEntry {
            path: rel,
            bytes: slice.to_vec(),
        });
    }
}

pub fn should_keep_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".js")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
        || lower.ends_with(".ts")
        || lower.ends_with(".mts")
        || lower.ends_with(".cts")
        || lower.ends_with(".jsx")
        || lower.ends_with(".tsx")
        || lower.ends_with(".map")
        || lower.ends_with(".html")
        || lower.ends_with(".htm")
    {
        return true;
    }
    let fname = lower.rsplit('/').next().unwrap_or(&lower);
    matches!(
        fname,
        "package.json"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | ".npmrc"
            | ".yarnrc.yml"
            | ".yarnrc.yaml"
            | "manifest.json"
            | "extension.vsixmanifest"
            | "electron-builder.yml"
            | "electron-builder.yaml"
            | "electron-builder.json"
    ) || crate::native::is_native_binary_path(&lower)
}

/// Helper to build a valid synthetic ASAR archive in memory (used by tests and `bundletrace demo`).
pub fn build_synthetic_asar(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut payload = Vec::new();
    let mut root_map = serde_json::Map::new();
    for (name, data) in files {
        let off = payload.len();
        payload.extend_from_slice(data);
        let hash = sha256_hex(data);
        let parts: Vec<&str> = name.split('/').collect();
        insert_tree(
            &mut root_map,
            &parts,
            serde_json::json!({
                "size": data.len(),
                "offset": off.to_string(),
                "integrity": {
                    "algorithm": "SHA256",
                    "hash": hash,
                    "blockSize": 4194304,
                    "blocks": [hash]
                }
            }),
        );
    }
    let header_json = serde_json::to_vec(&serde_json::json!({ "files": root_map })).expect("json");
    let json_len = header_json.len();
    let aligned_json_len = (json_len + 3) & !3;
    let inner_payload = 4 + aligned_json_len;
    let outer_size = 4 + inner_payload;
    let mut out = Vec::with_capacity(8 + outer_size + payload.len());
    out.extend_from_slice(&4u32.to_le_bytes());
    out.extend_from_slice(&(outer_size as u32).to_le_bytes());
    out.extend_from_slice(&(inner_payload as u32).to_le_bytes());
    out.extend_from_slice(&(json_len as u32).to_le_bytes());
    out.extend_from_slice(&header_json);
    out.resize(out.len() + (aligned_json_len - json_len), 0);
    out.extend_from_slice(&payload);
    out
}

fn insert_tree(map: &mut serde_json::Map<String, Value>, parts: &[&str], leaf: Value) {
    if parts.len() == 1 {
        map.insert(parts[0].to_string(), leaf);
        return;
    }
    let entry = map
        .entry(parts[0].to_string())
        .or_insert_with(|| serde_json::json!({ "files": {} }));
    if let Some(sub) = entry.get_mut("files").and_then(Value::as_object_mut) {
        insert_tree(sub, &parts[1..], leaf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn roundtrips_synthetic_asar_and_rejects_traversal() {
        let raw = build_synthetic_asar(&[
            ("package.json", br#"{"name":"demo","version":"1.0.0"}"#),
            ("dist/main.js", b"console.log('hi')"),
        ]);
        let res = read_asar_bytes(&raw, &ScanLimits::default()).unwrap();
        assert_eq!(res.entries.len(), 2);
        assert!(res.warnings.is_empty());

        let evil = build_synthetic_asar(&[("../evil.js", b"alert(1)")]);
        let res2 = read_asar_bytes(&evil, &ScanLimits::default()).unwrap();
        assert!(res2.entries.is_empty());
        assert_eq!(res2.skipped, 1);
    }

    proptest! {
        #[test]
        fn never_panics_on_arbitrary_asar_bytes(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = read_asar_bytes(&data, &ScanLimits::default());
        }
    }
}
