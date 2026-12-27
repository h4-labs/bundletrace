use bt_core::redact::sha256_hex;
use bt_core::{ComponentRecord, Confidence};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeBinaryInfo {
    pub path: String,
    pub format: String,
    pub size_bytes: usize,
    pub sha256: String,
    /// `Some(true)` = signature table/load-command present (not cryptographic trust verification);
    /// `Some(false)` = no signature table present; `None` = format does not define standard signing.
    pub signature_present: Option<bool>,
}

/// Returns true if a path inside an archive/bundle is a native binary or WebAssembly module.
pub fn is_native_binary_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".node")
        || lower.ends_with(".wasm")
        || lower.ends_with(".dll")
        || lower.ends_with(".exe")
        || lower.ends_with(".dylib")
        || lower.ends_with(".so")
}

fn read_u16_le(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u32_be(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn detect_pe_signature_present(b: &[u8]) -> Option<bool> {
    if b.len() < 0x40 || &b[0..2] != b"MZ" {
        return None;
    }
    let pe_off = read_u32_le(b, 0x3C)? as usize;
    if b.get(pe_off..pe_off.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let opt_off = pe_off.checked_add(24)?;
    let opt_magic = read_u16_le(b, opt_off)?;
    // DataDirectory[4] is IMAGE_DIRECTORY_ENTRY_SECURITY (WIN_CERTIFICATE).
    let sec_dir_off = match opt_magic {
        0x010B => opt_off.checked_add(96 + 4 * 8)?,  // PE32
        0x020B => opt_off.checked_add(112 + 4 * 8)?, // PE32+
        _ => return None,
    };
    let cert_off = read_u32_le(b, sec_dir_off)? as usize;
    let cert_size = read_u32_le(b, sec_dir_off.checked_add(4)?)? as usize;
    if cert_off == 0 || cert_size == 0 {
        return Some(false);
    }
    let end = cert_off.checked_add(cert_size)?;
    Some(end <= b.len())
}

fn detect_macho_signature_present(b: &[u8]) -> Option<bool> {
    if b.len() < 32 {
        return None;
    }
    let magic_le = read_u32_le(b, 0)?;
    match magic_le {
        0xFEED_FACF | 0xFEED_FACE => {
            let hdr_size = if magic_le == 0xFEED_FACF { 32 } else { 28 };
            let ncmds = read_u32_le(b, 16)? as usize;
            let mut off = hdr_size;
            for _ in 0..ncmds.min(4096) {
                let cmd = read_u32_le(b, off)?;
                let cmdsize = read_u32_le(b, off.checked_add(4)?)? as usize;
                if cmdsize < 8 {
                    break;
                }
                // LC_CODE_SIGNATURE = 0x1D
                if cmd == 0x1D {
                    return Some(true);
                }
                off = off.checked_add(cmdsize)?;
                if off > b.len() {
                    break;
                }
            }
            Some(false)
        }
        _ => {
            let magic_be = read_u32_be(b, 0)?;
            if magic_be == 0xCAFE_BABE || magic_be == 0xCAFE_BABF {
                // Fat Mach-O: inspect first slice conservatively.
                let nfat = read_u32_be(b, 4)? as usize;
                if nfat == 0 || nfat > 16 {
                    return None;
                }
                let entry_size = if magic_be == 0xCAFE_BABF { 32 } else { 20 };
                let slice_off = if magic_be == 0xCAFE_BABF {
                    let hi = read_u32_be(b, 16)? as u64;
                    let lo = read_u32_be(b, 20)? as u64;
                    usize::try_from((hi << 32) | lo).ok()?
                } else {
                    read_u32_be(b, 16)? as usize
                };
                if 8usize.checked_add(entry_size)? <= b.len() && slice_off < b.len() {
                    return detect_macho_signature_present(&b[slice_off..]);
                }
                None
            } else {
                None
            }
        }
    }
}

/// Inspect raw bytes of a native addon, sidecar executable, shared library, or WASM module safely.
pub fn inspect_native_binary(path: &str, bytes: &[u8]) -> NativeBinaryInfo {
    let sha = sha256_hex(bytes);
    let (format, sig) = if bytes.len() >= 4 && &bytes[0..4] == b"\0asm" {
        ("wasm", None)
    } else if bytes.len() >= 4 && &bytes[0..4] == b"\x7fELF" {
        ("elf", None)
    } else if let Some(s) = detect_pe_signature_present(bytes) {
        ("pe", Some(s))
    } else if let Some(s) = detect_macho_signature_present(bytes) {
        ("macho", Some(s))
    } else {
        ("unknown-binary", None)
    };
    NativeBinaryInfo {
        path: path.to_string(),
        format: format.to_string(),
        size_bytes: bytes.len(),
        sha256: sha,
        signature_present: sig,
    }
}

impl NativeBinaryInfo {
    pub fn to_component(&self) -> ComponentRecord {
        let name = self
            .path
            .rsplit('/')
            .next()
            .unwrap_or(&self.path)
            .to_string();
        ComponentRecord {
            name,
            version: None,
            purl: None,
            source: format!("binary:{}", self.format),
            license: None,
            file: self.path.clone(),
            sha256: Some(self.sha256.clone()),
            integrity: None,
            resolved: None,
            has_install_script: false,
            confidence: Confidence::High,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn recognizes_wasm_elf_and_unsigned_pe() {
        let wasm = b"\0asm\x01\x00\x00\x00";
        assert_eq!(inspect_native_binary("mod.wasm", wasm).format, "wasm");
        let elf = b"\x7fELF\x02\x01\x01\x00";
        assert_eq!(inspect_native_binary("addon.node", elf).format, "elf");

        let mut pe = vec![0u8; 256];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        pe[0x58..0x5A].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
        let info = inspect_native_binary("helper.exe", &pe);
        assert_eq!(info.format, "pe");
        assert_eq!(info.signature_present, Some(false));
    }

    proptest! {
        #[test]
        fn never_panics_on_arbitrary_binary_bytes(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = inspect_native_binary("fuzz.node", &data);
        }
    }
}
