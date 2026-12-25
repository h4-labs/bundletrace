use serde::{Deserialize, Serialize};

/// Hard resource limits enforced across every offline parser and analyzer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanLimits {
    pub max_file_bytes: usize,
    pub max_total_bytes: u64,
    pub max_files: usize,
    pub max_archive_entries: usize,
    pub max_asar_header_bytes: usize,
    pub max_zip_compression_ratio: u64,
    pub max_sourcemap_bytes: usize,
    pub max_har_bytes: u64,
    pub max_har_entries: usize,
    pub max_findings: usize,
    pub max_depth: usize,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: 32 * 1024 * 1024,
            max_total_bytes: 512 * 1024 * 1024,
            max_files: 5_000,
            max_archive_entries: 25_000,
            max_asar_header_bytes: 64 * 1024 * 1024,
            max_zip_compression_ratio: 200,
            max_sourcemap_bytes: 64 * 1024 * 1024,
            max_har_bytes: 256 * 1024 * 1024,
            max_har_entries: 50_000,
            max_findings: 20_000,
            max_depth: 32,
        }
    }
}
