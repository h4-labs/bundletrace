use bt_core::ScanLimits;
use std::io::{Cursor, Read};
use thiserror::Error;
use zip::ZipArchive;

use crate::asar::{should_keep_file, AsarEntry, AsarReadResult};

#[derive(Debug, Error)]
pub enum ArchiveError {
    #[error("invalid CRX header: {0}")]
    InvalidCrx(&'static str),
    #[error("invalid ZIP archive: {0}")]
    Zip(String),
}

/// Strip a Chrome CRX2 or CRX3 envelope to return the underlying ZIP bytes slice.
/// Returns the input unchanged if it does not begin with the `Cr24` magic.
pub fn strip_crx_header(bytes: &[u8]) -> Result<&[u8], ArchiveError> {
    if bytes.len() < 4 || &bytes[0..4] != b"Cr24" {
        return Ok(bytes);
    }
    if bytes.len() < 12 {
        return Err(ArchiveError::InvalidCrx("truncated CRX header"));
    }
    let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    match version {
        2 => {
            if bytes.len() < 16 {
                return Err(ArchiveError::InvalidCrx("truncated CRX2 header"));
            }
            let pk_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
            let sig_len = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
            let start = 16usize
                .checked_add(pk_len)
                .and_then(|v| v.checked_add(sig_len))
                .ok_or(ArchiveError::InvalidCrx("CRX2 offset overflow"))?;
            if start > bytes.len() {
                return Err(ArchiveError::InvalidCrx("CRX2 payload past EOF"));
            }
            Ok(&bytes[start..])
        }
        3 => {
            let hdr_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
            let start = 12usize
                .checked_add(hdr_len)
                .ok_or(ArchiveError::InvalidCrx("CRX3 offset overflow"))?;
            if start > bytes.len() {
                return Err(ArchiveError::InvalidCrx("CRX3 payload past EOF"));
            }
            Ok(&bytes[start..])
        }
        _ => Err(ArchiveError::InvalidCrx("unsupported CRX version")),
    }
}

/// Read a `.vsix`, `.crx`, or `.zip` archive safely with zip-slip, symlink, and zip-bomb guards.
pub fn read_zip_or_crx_bytes(
    bytes: &[u8],
    limits: &ScanLimits,
) -> Result<AsarReadResult, ArchiveError> {
    let zip_bytes = strip_crx_header(bytes)?;
    let cursor = Cursor::new(zip_bytes);
    let mut archive = ZipArchive::new(cursor).map_err(|e| ArchiveError::Zip(e.to_string()))?;

    let mut out = AsarReadResult::default();
    let mut total_bytes = 0u64;
    let total_entries = archive.len();

    for idx in 0..total_entries {
        if idx >= limits.max_archive_entries {
            out.truncated = true;
            out.warnings
                .push("archive max_archive_entries limit reached".to_string());
            break;
        }
        let Ok(file) = archive.by_index(idx) else {
            out.skipped += 1;
            continue;
        };
        if file.is_dir() || file.is_symlink() {
            out.skipped += 1;
            continue;
        }
        let Some(safe_path) = file.enclosed_name().map(|p| p.to_path_buf()) else {
            out.skipped += 1;
            out.warnings
                .push("skipped unsafe archive entry path (traversal)".to_string());
            continue;
        };
        let rel = safe_path
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        if !should_keep_file(&rel) {
            out.skipped += 1;
            continue;
        }
        let claimed = file.size();
        let compressed = file.compressed_size().max(1);
        if claimed > limits.max_file_bytes as u64 {
            out.skipped += 1;
            continue;
        }
        if claimed > 1024 * 1024 && claimed / compressed > limits.max_zip_compression_ratio {
            out.skipped += 1;
            out.warnings
                .push(format!("skipped high compression-ratio entry: {rel}"));
            continue;
        }
        if total_bytes.saturating_add(claimed) > limits.max_total_bytes {
            out.truncated = true;
            out.warnings
                .push("archive max_total_bytes limit reached".to_string());
            break;
        }
        if out.entries.len() >= limits.max_files {
            out.truncated = true;
            out.warnings
                .push("archive max_files limit reached".to_string());
            break;
        }
        // Bounded read prevents memory exhaustion even if ZIP header lied about uncompressed size.
        let max_read = limits.max_file_bytes as u64 + 1;
        let mut buf = Vec::new();
        if file.take(max_read).read_to_end(&mut buf).is_err() {
            out.skipped += 1;
            out.warnings.push(format!("failed to read entry: {rel}"));
            continue;
        }
        if buf.len() as u64 > limits.max_file_bytes as u64 {
            out.skipped += 1;
            out.warnings.push(format!(
                "entry exceeded max_file_bytes while inflating: {rel}"
            ));
            continue;
        }
        let actual_len = buf.len() as u64;
        if actual_len > 1024 * 1024 && actual_len / compressed > limits.max_zip_compression_ratio {
            out.skipped += 1;
            out.warnings.push(format!(
                "skipped high compression-ratio entry after inflate: {rel}"
            ));
            continue;
        }
        if total_bytes.saturating_add(actual_len) > limits.max_total_bytes {
            out.truncated = true;
            out.warnings
                .push("archive max_total_bytes limit reached".to_string());
            break;
        }
        total_bytes = total_bytes.saturating_add(actual_len);
        out.entries.push(AsarEntry {
            path: rel,
            bytes: buf,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    #[test]
    fn reads_crx3_wrapped_zip_and_rejects_bad_headers() {
        let mut zip_buf = Vec::new();
        {
            let mut w = zip::ZipWriter::new(Cursor::new(&mut zip_buf));
            w.start_file("manifest.json", SimpleFileOptions::default())
                .unwrap();
            w.write_all(br#"{"manifest_version":3,"name":"demo"}"#)
                .unwrap();
            w.start_file("bg.js", SimpleFileOptions::default()).unwrap();
            w.write_all(b"fetch('https://api.example.com/v1/ping')")
                .unwrap();
            w.finish().unwrap();
        }
        let mut crx = Vec::new();
        crx.extend_from_slice(b"Cr24");
        crx.extend_from_slice(&3u32.to_le_bytes());
        crx.extend_from_slice(&4u32.to_le_bytes());
        crx.extend_from_slice(&[1, 2, 3, 4]);
        crx.extend_from_slice(&zip_buf);

        let res = read_zip_or_crx_bytes(&crx, &ScanLimits::default()).unwrap();
        assert_eq!(res.entries.len(), 2);
        assert!(strip_crx_header(b"Cr24\x03\x00\x00\x00\xff\xff\xff\xff").is_err());
    }

    #[test]
    fn rejects_high_compression_ratio_entry_even_if_header_lies() {
        let mut zip_buf = Vec::new();
        let payload = vec![b' '; 2 * 1024 * 1024];
        {
            let mut w = zip::ZipWriter::new(Cursor::new(&mut zip_buf));
            w.start_file("bomb.js", SimpleFileOptions::default())
                .unwrap();
            w.write_all(&payload).unwrap();
            w.finish().unwrap();
        }
        // First verify genuine high-ratio entry triggers the ratio warning.
        let ratio_res = read_zip_or_crx_bytes(&zip_buf, &ScanLimits::default()).unwrap();
        assert!(ratio_res.entries.is_empty());
        assert_eq!(ratio_res.skipped, 1);
        assert!(
            ratio_res
                .warnings
                .iter()
                .any(|w| w.contains("high compression-ratio")),
            "warnings={:?}",
            ratio_res.warnings
        );

        // Next spoof uncompressed_size in both local file header and central directory to 100 bytes;
        // zip header validation and/or post-inflate ratio guard must still reject it.
        let fake_size = 100u32.to_le_bytes();
        let mut i = 0;
        while i + 30 <= zip_buf.len() {
            if &zip_buf[i..i + 4] == b"PK\x03\x04" {
                zip_buf[i + 22..i + 26].copy_from_slice(&fake_size);
                i += 30;
            } else if &zip_buf[i..i + 4] == b"PK\x01\x02" && i + 46 <= zip_buf.len() {
                zip_buf[i + 24..i + 28].copy_from_slice(&fake_size);
                i += 46;
            } else {
                i += 1;
            }
        }
        let res = read_zip_or_crx_bytes(&zip_buf, &ScanLimits::default()).unwrap();
        assert!(res.entries.is_empty(), "expected bomb.js to be skipped");
        assert_eq!(res.skipped, 1);
        assert!(
            res.warnings
                .iter()
                .any(|w| w.contains("high compression-ratio") || w.contains("failed to read entry")),
            "warnings={:?}",
            res.warnings
        );
    }

    proptest! {
        #[test]
        fn never_panics_on_arbitrary_crx_or_zip(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = read_zip_or_crx_bytes(&data, &ScanLimits::default());
        }
    }
}
