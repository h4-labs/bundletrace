use bt_core::{BinarySigningAudit, ElectronBinaryAudit, ElectronFuseAudit, ElectronFuseEntry};
use std::collections::{BTreeSet, HashSet};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

/// Official Electron fuse wire v1 sentinel embedded in PE/Mach-O/ELF binaries.
pub const ELECTRON_FUSE_SENTINEL: &[u8] = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX";

const FUSE_V1_NAMES: &[&str] = &[
    "RunAsNode",
    "EnableCookieEncryption",
    "EnableNodeOptionsEnvironmentVariable",
    "EnableNodeCliInspectArguments",
    "EnableEmbeddedAsarIntegrityValidation",
    "OnlyLoadAppFromAsar",
    "LoadBrowserProcessSpecificV8Snapshot",
    "GrantFileProtocolExtraPrivileges",
    "WasmTrapHandlers",
];

const INJECTION_ENTITLEMENTS: &[&str] = &[
    "com.apple.security.get-task-allow",
    "com.apple.security.cs.debugger",
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.cs.allow-dyld-environment-variables",
    "com.apple.security.cs.disable-executable-page-protection",
];

const MH_MAGIC_64: u32 = 0xFEED_FACF;
const MH_EXECUTE: u32 = 2;
const FAT_MAGIC: u32 = 0xCAFE_BABE;
const FAT_MAGIC_64: u32 = 0xCAFE_BABF;
const LC_CODE_SIGNATURE: u32 = 0x1D;
const PE_MAGIC_32: u16 = 0x010B;
const PE_MAGIC_64: u16 = 0x020B;
const WIN_CERT_PKCS: u16 = 0x0002;
const CS_MAGIC_EMBEDDED_SIG: u32 = 0xFADE_0CC0;
const CS_MAGIC_CODE_DIR: u32 = 0xFADE_0C02;
const CS_MAGIC_ENTITLE: u32 = 0xFADE_7171;
const CS_SLOT_CODE_DIR: u32 = 0x0;
const CS_SLOT_ENTITLE: u32 = 0x5;
const CS_SLOT_ALT_BASE: u32 = 0x1000;
const CS_ADHOC: u32 = 0x0000_0002;
const CS_RUNTIME: u32 = 0x0001_0000;
const MAX_CERT_OR_SIG_BYTES: u64 = 64 * 1024 * 1024;
const STREAM_CHUNK_SIZE: usize = 4 * 1024 * 1024;
const STREAM_OVERLAP: usize = 128;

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

fn read_u64_be(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    Some(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let limit = haystack.len() - needle.len() + 1;
    let mut i = 0;
    while i < limit {
        let rel = haystack[i..limit].iter().position(|&b| b == first)?;
        let pos = i + rel;
        if &haystack[pos..pos + needle.len()] == needle {
            return Some(pos);
        }
        i = pos + 1;
    }
    None
}

fn decode_fuse_wire(after: &[u8]) -> Option<(u8, usize, Vec<ElectronFuseEntry>)> {
    if after.len() < 2 {
        return None;
    }
    let ver = after[0];
    let wlen = after[1] as usize;
    if ver != 1 || wlen == 0 || wlen > 64 || after.len() < 2 + wlen {
        return None;
    }
    let mut fuses = Vec::with_capacity(wlen);
    for i in 0..wlen {
        let raw = after[2 + i];
        let state = match raw {
            b'0' => "DISABLED",
            b'1' => "ENABLED",
            b'r' => "REMOVED",
            b'i' => "INHERIT",
            _ => "UNKNOWN",
        };
        let name = FUSE_V1_NAMES
            .get(i)
            .map(|s| (*s).to_string())
            .unwrap_or_else(|| format!("Fuse_{i}"));
        fuses.push(ElectronFuseEntry {
            index: i,
            name,
            raw,
            state: state.to_string(),
        });
    }
    Some((ver, wlen, fuses))
}

fn parse_semver_bytes(b: &[u8]) -> Option<(String, usize)> {
    let mut parts = [0u32; 3];
    let mut idx = 0usize;
    for (p, part) in parts.iter_mut().enumerate() {
        let start = idx;
        while idx < b.len() && b[idx].is_ascii_digit() && idx - start < 3 {
            idx += 1;
        }
        if idx == start {
            return None;
        }
        let s = std::str::from_utf8(&b[start..idx]).ok()?;
        *part = s.parse::<u32>().ok()?;
        if p < 2 {
            if b.get(idx) != Some(&b'.') {
                return None;
            }
            idx += 1;
        }
    }
    if parts[0] == 0 {
        return None;
    }
    Some((format!("{}.{}.{}", parts[0], parts[1], parts[2]), idx))
}

fn detect_electron_version(data: &[u8]) -> Option<(String, bool)> {
    let needle = b"Electron/";
    let mut fallback: Option<String> = None;
    let mut pos = 0usize;
    let mut seen = 0usize;
    while pos < data.len() && seen < 64 {
        let Some(rel) = find_bytes(&data[pos..], needle) else {
            break;
        };
        let abs = pos + rel;
        seen += 1;
        if let Some((ver, _consumed)) = parse_semver_bytes(&data[abs + needle.len()..]) {
            // Prefer User-Agent strings containing "Chrome/... Electron/X.Y.Z"
            let win_start = abs.saturating_sub(32);
            if find_bytes(&data[win_start..abs], b"Chrome/").is_some() {
                return Some((ver, true));
            }
            if fallback.is_none() {
                fallback = Some(ver);
            }
        }
        pos = abs + needle.len();
    }
    fallback.map(|v| (v, false))
}

/// Checks whether an Electron semver precedes the patched releases (39.8.8, 40.9.0, 41.2.1)
/// for CVE-2026-70597 (PID-recycling fuse bypass advisory).
pub fn is_vulnerable_cve_2026_70597(ver: &str) -> bool {
    let mut it = ver.trim().split('.');
    let (Some(maj), Some(min), Some(pat)) = (
        it.next().and_then(|s| s.parse::<u32>().ok()),
        it.next().and_then(|s| s.parse::<u32>().ok()),
        it.next().and_then(|s| s.parse::<u32>().ok()),
    ) else {
        return false;
    };
    if it.next().is_some() || maj == 0 {
        return false;
    }
    match maj {
        m if m < 39 => true,
        39 => min < 8 || (min == 8 && pat < 8),
        40 => min < 9,
        41 => min < 2 || (min == 2 && pat < 1),
        _ => false,
    }
}

fn fuse_state<'a>(fuses: &'a [ElectronFuseEntry], name: &str) -> Option<&'a str> {
    fuses
        .iter()
        .find(|f| f.name == name)
        .map(|f| f.state.as_str())
}

/// Computes an Electron fuse hardening grade (`A+`, `A`, `B`, `C`, `D`, `F`, or `N/A`).
pub fn compute_fuse_grade(found: bool, fuses: &[ElectronFuseEntry]) -> String {
    if !found {
        return "N/A".to_string();
    }
    let run_as_node_off = matches!(
        fuse_state(fuses, "RunAsNode"),
        Some("DISABLED") | Some("REMOVED")
    );
    let node_opts_off = matches!(
        fuse_state(fuses, "EnableNodeOptionsEnvironmentVariable"),
        Some("DISABLED") | Some("REMOVED")
    );
    let inspect_off = matches!(
        fuse_state(fuses, "EnableNodeCliInspectArguments"),
        Some("DISABLED") | Some("REMOVED")
    );
    let asar_int_on = fuse_state(fuses, "EnableEmbeddedAsarIntegrityValidation") == Some("ENABLED");
    let only_asar_on = fuse_state(fuses, "OnlyLoadAppFromAsar") == Some("ENABLED");
    let cookie_enc_on = fuse_state(fuses, "EnableCookieEncryption") == Some("ENABLED");

    let mut score = 0u8;
    if run_as_node_off {
        score += 2;
    }
    if node_opts_off {
        score += 1;
    }
    if inspect_off {
        score += 1;
    }
    if asar_int_on {
        score += 2;
    }
    if only_asar_on {
        score += 1;
    }
    if run_as_node_off && node_opts_off && inspect_off && asar_int_on && only_asar_on {
        return if cookie_enc_on { "A+" } else { "A" }.to_string();
    }
    match score {
        5..=6 => "B",
        4 => "C",
        2..=3 => "D",
        _ => "F",
    }
    .to_string()
}

/// Scans an in-memory buffer for Electron Fuse v1 wires and version strings.
pub fn scan_electron_fuses_bytes(label: &str, data: &[u8]) -> ElectronFuseAudit {
    let mut audit = ElectronFuseAudit {
        binary_path: label.to_string(),
        found: false,
        offset: None,
        wire_version: None,
        wire_length: None,
        electron_version: None,
        version_from_ua: false,
        vulnerable_cve_2026_70597: false,
        fuses: Vec::new(),
        grade: "N/A".to_string(),
        slice_count: 0,
    };
    let mut pos = 0usize;
    let mut first_off = 0usize;
    while pos < data.len() {
        let Some(rel) = find_bytes(&data[pos..], ELECTRON_FUSE_SENTINEL) else {
            break;
        };
        let abs = pos + rel;
        let after = &data[abs + ELECTRON_FUSE_SENTINEL.len()..];
        if let Some((ver, wlen, fuses)) = decode_fuse_wire(after) {
            if !audit.found {
                audit.found = true;
                audit.offset = Some(abs as u64);
                audit.wire_version = Some(ver);
                audit.wire_length = Some(wlen);
                audit.fuses = fuses;
                audit.slice_count = 1;
                first_off = abs;
            } else if abs > first_off + 64 && audit.slice_count < 16 {
                audit.slice_count += 1;
            }
        }
        pos = abs + ELECTRON_FUSE_SENTINEL.len();
    }
    if let Some((ver, is_ua)) = detect_electron_version(data) {
        audit.vulnerable_cve_2026_70597 = is_vulnerable_cve_2026_70597(&ver);
        audit.electron_version = Some(ver);
        audit.version_from_ua = is_ua;
    }
    audit.grade = compute_fuse_grade(audit.found, &audit.fuses);
    audit
}

/// Streams a binary file in overlapping 4 MiB chunks to locate Electron Fuse v1 wires
/// and embedded version strings without loading multi-hundred-MB binaries into memory.
pub fn scan_electron_fuses_file(path: &Path) -> io::Result<ElectronFuseAudit> {
    let mut f = File::open(path)?;
    let label = path.to_string_lossy().replace('\\', "/");
    let mut audit = ElectronFuseAudit {
        binary_path: label,
        found: false,
        offset: None,
        wire_version: None,
        wire_length: None,
        electron_version: None,
        version_from_ua: false,
        vulnerable_cve_2026_70597: false,
        fuses: Vec::new(),
        grade: "N/A".to_string(),
        slice_count: 0,
    };
    let mut buf = vec![0u8; STREAM_CHUNK_SIZE + STREAM_OVERLAP];
    let mut seen_offsets = HashSet::new();
    let mut base_offset = 0u64;
    let mut carry = 0usize;
    let mut first_off = 0u64;

    loop {
        let n = f.read(&mut buf[carry..carry + STREAM_CHUNK_SIZE])?;
        let total = carry + n;
        if total > 0 {
            let window = &buf[..total];
            let mut pos = 0usize;
            while pos < window.len() {
                let Some(rel) = find_bytes(&window[pos..], ELECTRON_FUSE_SENTINEL) else {
                    break;
                };
                let abs = base_offset + (pos + rel) as u64;
                let after = &window[pos + rel + ELECTRON_FUSE_SENTINEL.len()..];
                if !seen_offsets.contains(&abs) {
                    if let Some((ver, wlen, fuses)) = decode_fuse_wire(after) {
                        seen_offsets.insert(abs);
                        if !audit.found {
                            audit.found = true;
                            audit.offset = Some(abs);
                            audit.wire_version = Some(ver);
                            audit.wire_length = Some(wlen);
                            audit.fuses = fuses;
                            audit.slice_count = 1;
                            first_off = abs;
                        } else if abs > first_off + 64 && audit.slice_count < 16 {
                            audit.slice_count += 1;
                        }
                    }
                }
                pos += rel + ELECTRON_FUSE_SENTINEL.len();
            }
            if !audit.version_from_ua {
                if let Some((ver, is_ua)) = detect_electron_version(window) {
                    if is_ua || audit.electron_version.is_none() {
                        audit.vulnerable_cve_2026_70597 = is_vulnerable_cve_2026_70597(&ver);
                        audit.electron_version = Some(ver);
                        audit.version_from_ua = is_ua;
                    }
                }
            }
        }
        if n == 0 {
            break;
        }
        if total > STREAM_OVERLAP {
            buf.copy_within(total - STREAM_OVERLAP..total, 0);
            base_offset += (total - STREAM_OVERLAP) as u64;
            carry = STREAM_OVERLAP;
        } else {
            carry = total;
        }
    }
    audit.grade = compute_fuse_grade(audit.found, &audit.fuses);
    Ok(audit)
}

fn empty_signing(label: &str, format: &str) -> BinarySigningAudit {
    BinarySigningAudit {
        binary_path: label.to_string(),
        format: format.to_string(),
        signed: false,
        adhoc: false,
        hardened_runtime: false,
        team_id: None,
        signing_id: None,
        arches: Vec::new(),
        signature_count: 0,
        injection_entitlements: Vec::new(),
    }
}

fn count_win_cert_pkcs(cert_bytes: &[u8]) -> usize {
    let mut count = 0usize;
    let mut pos = 0usize;
    let end = cert_bytes.len();
    while pos + 8 <= end {
        let Some(dw_len) = read_u32_le(cert_bytes, pos).map(|v| v as u64) else {
            break;
        };
        let Some(w_type) = read_u16_le(cert_bytes, pos + 6) else {
            break;
        };
        if dw_len < 8 || dw_len > (end - pos) as u64 {
            break;
        }
        if w_type == WIN_CERT_PKCS {
            count += 1;
        }
        let step = (dw_len + 7) & !7;
        if step > (end - pos) as u64 {
            break;
        }
        pos += step as usize;
    }
    count
}

fn parse_pe_security_dir(buf: &[u8], pe_off: usize, file_size: u64) -> Option<(u64, u64)> {
    if buf.get(pe_off..pe_off.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let opt_sz = read_u16_le(buf, pe_off.checked_add(20)?)? as usize;
    let opt_off = pe_off.checked_add(24)?;
    if opt_off.checked_add(opt_sz)? > buf.len() {
        return None;
    }
    let magic = read_u16_le(buf, opt_off)?;
    let (num_dd_off, dd_off) = match magic {
        PE_MAGIC_32 => (opt_off.checked_add(92)?, opt_off.checked_add(96)?),
        PE_MAGIC_64 => (opt_off.checked_add(108)?, opt_off.checked_add(112)?),
        _ => return None,
    };
    let num_dd = read_u32_le(buf, num_dd_off)?;
    if num_dd < 5 {
        return Some((0, 0));
    }
    let sec_off = read_u32_le(buf, dd_off.checked_add(32)?)? as u64;
    let sec_sz = read_u32_le(buf, dd_off.checked_add(36)?)? as u64;
    if sec_off == 0 || sec_sz < 8 || sec_off > file_size || sec_sz > file_size - sec_off {
        return Some((0, 0));
    }
    Some((sec_off, sec_sz))
}

fn read_c_str(buf: &[u8], off: usize) -> Option<String> {
    if off == 0 || off >= buf.len() {
        return None;
    }
    let rest = &buf[off..];
    let len = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    let s = String::from_utf8_lossy(&rest[..len]).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn parse_xml_entitlements_true(xml_bytes: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(xml_bytes);
    let mut found = Vec::new();
    for key in INJECTION_ENTITLEMENTS {
        let needle = format!("<key>{key}</key>");
        if let Some(pos) = text.find(&needle) {
            let after = text[pos + needle.len()..].trim_start();
            if after.starts_with("<true/>") || after.starts_with("<true />") {
                found.push((*key).to_string());
            }
        }
    }
    found
}

struct MachOSliceInfo {
    arch: &'static str,
    signed: bool,
    adhoc: bool,
    hr: bool,
    team_id: Option<String>,
    signing_id: Option<String>,
    inj: Vec<String>,
}

fn arch_name(cpu: u32) -> &'static str {
    match cpu {
        0x0100_0007 => "x86_64",
        0x0100_000C => "arm64",
        _ => "other",
    }
}

fn parse_super_blob(sb: &[u8], out: &mut MachOSliceInfo) {
    if sb.len() < 12 || read_u32_be(sb, 0) != Some(CS_MAGIC_EMBEDDED_SIG) {
        return;
    }
    let mut total_len = read_u32_be(sb, 4).unwrap_or(0) as usize;
    if total_len < 12 || total_len > sb.len() {
        total_len = sb.len();
    }
    let count = read_u32_be(sb, 8).unwrap_or(0) as usize;
    if count > 256 || 12 + count.saturating_mul(8) > total_len {
        return;
    }
    let mut found_cd = false;
    let mut best_hash_type = 0u8;
    for i in 0..count {
        let slot_type = read_u32_be(sb, 12 + i * 8).unwrap_or(0);
        let slot_off = read_u32_be(sb, 16 + i * 8).unwrap_or(0) as usize;
        if slot_off > total_len || total_len - slot_off < 8 {
            continue;
        }
        let bm = read_u32_be(sb, slot_off).unwrap_or(0);
        let bl = read_u32_be(sb, slot_off + 4).unwrap_or(0) as usize;
        if bl < 8 || bl > total_len - slot_off {
            continue;
        }
        let blob = &sb[slot_off..slot_off + bl];
        let is_cd_slot = slot_type == CS_SLOT_CODE_DIR
            || (CS_SLOT_ALT_BASE..CS_SLOT_ALT_BASE + 6).contains(&slot_type);
        if is_cd_slot && bm == CS_MAGIC_CODE_DIR && blob.len() >= 44 {
            let ver = read_u32_be(blob, 8).unwrap_or(0);
            let flags = read_u32_be(blob, 12).unwrap_or(0);
            let ident_off = read_u32_be(blob, 20).unwrap_or(0) as usize;
            let hash_type = blob[37];
            if !found_cd || (hash_type == 2 && best_hash_type != 2) {
                found_cd = true;
                best_hash_type = hash_type;
                out.signed = true;
                out.adhoc = (flags & CS_ADHOC) != 0;
                out.hr = (flags & CS_RUNTIME) != 0;
                out.signing_id = read_c_str(blob, ident_off);
                if ver >= 0x20200 && blob.len() >= 52 {
                    let team_off = read_u32_be(blob, 48).unwrap_or(0) as usize;
                    out.team_id = read_c_str(blob, team_off);
                }
            }
        } else if slot_type == CS_SLOT_ENTITLE && bm == CS_MAGIC_ENTITLE {
            out.inj.extend(parse_xml_entitlements_true(&blob[8..]));
        }
    }
}

fn parse_macho_slice(slice: &[u8], expected_cpu: u32) -> Option<MachOSliceInfo> {
    if slice.len() < 32 {
        return None;
    }
    if read_u32_le(slice, 0)? != MH_MAGIC_64 {
        return None;
    }
    let cpu = read_u32_le(slice, 4)?;
    if expected_cpu != 0 && cpu != expected_cpu {
        return None;
    }
    if read_u32_le(slice, 12)? != MH_EXECUTE {
        return None;
    }
    let ncmds = read_u32_le(slice, 16)?;
    let sizeofcmds = read_u32_le(slice, 20)? as usize;
    let cmd_end = 32usize.saturating_add(sizeofcmds).min(slice.len());
    let mut info = MachOSliceInfo {
        arch: arch_name(cpu),
        signed: false,
        adhoc: false,
        hr: false,
        team_id: None,
        signing_id: None,
        inj: Vec::new(),
    };
    let mut pos = 32usize;
    for _ in 0..ncmds.min(4096) {
        if pos + 8 > cmd_end {
            break;
        }
        let cmd = read_u32_le(slice, pos).unwrap_or(0);
        let cmd_sz = read_u32_le(slice, pos + 4).unwrap_or(0) as usize;
        if cmd_sz < 8 || pos.saturating_add(cmd_sz) > cmd_end {
            break;
        }
        if cmd == LC_CODE_SIGNATURE && cmd_sz >= 16 {
            let sig_off = read_u32_le(slice, pos + 8).unwrap_or(0) as u64;
            let sig_sz = read_u32_le(slice, pos + 12).unwrap_or(0) as u64;
            let sl_len = slice.len() as u64;
            if sig_off > 0 && sig_off <= sl_len && sig_sz >= 12 && sig_sz <= sl_len - sig_off {
                parse_super_blob(
                    &slice[sig_off as usize..(sig_off + sig_sz) as usize],
                    &mut info,
                );
            }
            break;
        }
        pos += cmd_sz;
    }
    Some(info)
}

fn inspect_macho_bytes(label: &str, data: &[u8]) -> BinarySigningAudit {
    let Some(be_magic) = read_u32_be(data, 0) else {
        return empty_signing(label, "unknown");
    };
    let mut slices = Vec::new();
    if be_magic == FAT_MAGIC || be_magic == FAT_MAGIC_64 {
        let nfat = read_u32_be(data, 4).unwrap_or(0) as usize;
        if (1..=16).contains(&nfat) {
            let mut pos = 8usize;
            for _ in 0..nfat {
                let (cpu, off, sz) = if be_magic == FAT_MAGIC {
                    if pos + 20 > data.len() {
                        break;
                    }
                    let c = read_u32_be(data, pos).unwrap_or(0);
                    let o = read_u32_be(data, pos + 8).unwrap_or(0) as u64;
                    let s = read_u32_be(data, pos + 12).unwrap_or(0) as u64;
                    pos += 20;
                    (c, o, s)
                } else {
                    if pos + 32 > data.len() {
                        break;
                    }
                    let c = read_u32_be(data, pos).unwrap_or(0);
                    let o = read_u64_be(data, pos + 8).unwrap_or(0);
                    let s = read_u64_be(data, pos + 16).unwrap_or(0);
                    pos += 32;
                    (c, o, s)
                };
                let dlen = data.len() as u64;
                if off <= dlen && sz >= 32 && sz <= dlen - off {
                    if let Some(sl) =
                        parse_macho_slice(&data[off as usize..(off + sz) as usize], cpu)
                    {
                        slices.push(sl);
                    }
                }
            }
        }
    } else if let Some(sl) = parse_macho_slice(data, 0) {
        slices.push(sl);
    }
    if slices.is_empty() {
        return empty_signing(label, "unknown");
    }
    let mut rep = empty_signing(label, "macho");
    rep.signed = true;
    rep.hardened_runtime = true;
    let mut inj = BTreeSet::new();
    for sl in slices {
        rep.arches.push(sl.arch.to_string());
        if !sl.signed {
            rep.signed = false;
            rep.hardened_runtime = false;
        }
        if sl.adhoc {
            rep.adhoc = true;
        }
        if !sl.hr {
            rep.hardened_runtime = false;
        }
        if rep.team_id.is_none() {
            rep.team_id = sl.team_id;
        }
        if rep.signing_id.is_none() {
            rep.signing_id = sl.signing_id;
        }
        inj.extend(sl.inj);
    }
    rep.signature_count = if rep.signed { rep.arches.len() } else { 0 };
    rep.injection_entitlements = inj.into_iter().collect();
    rep
}

/// Inspects raw PE32/PE32+ or Mach-O (thin 64-bit / Fat universal) code-signing metadata.
pub fn inspect_binary_signing_bytes(label: &str, data: &[u8]) -> BinarySigningAudit {
    if data.len() < 32 {
        return empty_signing(label, "unknown");
    }
    if data.starts_with(b"\x7fELF") {
        return empty_signing(label, "elf");
    }
    if data.starts_with(b"MZ") && data.len() >= 0x40 {
        let Some(pe_off) = read_u32_le(data, 0x3C).map(|v| v as usize) else {
            return empty_signing(label, "unknown");
        };
        let Some((sec_off, sec_sz)) = parse_pe_security_dir(data, pe_off, data.len() as u64) else {
            return empty_signing(label, "unknown");
        };
        let mut rep = empty_signing(label, "pe");
        if sec_off > 0 && sec_sz >= 8 {
            let certs = &data[sec_off as usize..(sec_off + sec_sz) as usize];
            let count = count_win_cert_pkcs(certs);
            rep.signed = count > 0;
            rep.signature_count = count;
        }
        return rep;
    }
    inspect_macho_bytes(label, data)
}

/// Inspects PE32/PE32+, Mach-O, or ELF code-signing metadata directly from disk.
/// For large PE binaries (>64 MiB), seeks directly to headers and `WIN_CERTIFICATE`.
pub fn inspect_binary_signing_file(path: &Path) -> io::Result<BinarySigningAudit> {
    let label = path.to_string_lossy().replace('\\', "/");
    let mut f = File::open(path)?;
    let file_size = f.metadata()?.len();
    let head_len = file_size.min(4096) as usize;
    let mut head = vec![0u8; head_len];
    f.read_exact(&mut head)?;

    if head.starts_with(b"\x7fELF") {
        return Ok(empty_signing(&label, "elf"));
    }
    if head.starts_with(b"MZ") {
        if head.len() < 0x40 {
            return Ok(empty_signing(&label, "unknown"));
        }
        let pe_off = read_u32_le(&head, 0x3C).unwrap_or(0) as u64;
        if pe_off + 26 > file_size {
            return Ok(empty_signing(&label, "unknown"));
        }
        let sec = if pe_off + 256 <= head.len() as u64 {
            parse_pe_security_dir(&head, pe_off as usize, file_size)
        } else {
            let hdr_len = (file_size - pe_off).min(4096) as usize;
            let mut pe_buf = vec![0u8; hdr_len];
            f.seek(SeekFrom::Start(pe_off))?;
            f.read_exact(&mut pe_buf)?;
            parse_pe_security_dir(&pe_buf, 0, file_size)
        };
        let Some((sec_off, sec_sz)) = sec else {
            return Ok(empty_signing(&label, "unknown"));
        };
        let mut rep = empty_signing(&label, "pe");
        if sec_off > 0 && (8..=MAX_CERT_OR_SIG_BYTES).contains(&sec_sz) {
            let mut certs = vec![0u8; sec_sz as usize];
            f.seek(SeekFrom::Start(sec_off))?;
            f.read_exact(&mut certs)?;
            let count = count_win_cert_pkcs(&certs);
            rep.signed = count > 0;
            rep.signature_count = count;
        }
        return Ok(rep);
    }
    if file_size > MAX_CERT_OR_SIG_BYTES {
        return Ok(empty_signing(&label, "unknown"));
    }
    let mut data = Vec::with_capacity(file_size as usize);
    f.seek(SeekFrom::Start(0))?;
    f.read_to_end(&mut data)?;
    Ok(inspect_macho_bytes(&label, &data))
}

/// Returns true if raw leading bytes look like a PE, Mach-O, or ELF executable.
pub fn is_executable_magic(head: &[u8]) -> bool {
    if head.len() < 4 {
        return false;
    }
    if head.starts_with(b"MZ") || head.starts_with(b"\x7fELF") {
        return true;
    }
    matches!(read_u32_le(head, 0), Some(0xFEED_FACF | 0xFEED_FACE))
        || matches!(read_u32_be(head, 0), Some(FAT_MAGIC | FAT_MAGIC_64))
}

/// Runs both fuse scanning and signing inspection against an Electron host binary
/// (and optionally a separate main executable for macOS signing where fuses live in `Electron Framework`).
pub fn audit_electron_binary_files(
    fuse_binary: &Path,
    signing_binary: Option<&Path>,
) -> io::Result<ElectronBinaryAudit> {
    let fuses = scan_electron_fuses_file(fuse_binary)?;
    let sig_target = signing_binary.unwrap_or(fuse_binary);
    let signing = inspect_binary_signing_file(sig_target)?;
    Ok(ElectronBinaryAudit { fuses, signing })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn make_pe32plus(signed: bool) -> Vec<u8> {
        let mut pe = vec![0u8; 512];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        // SizeOfOptionalHeader = 240
        pe[0x40 + 20..0x40 + 22].copy_from_slice(&240u16.to_le_bytes());
        let opt = 0x40 + 24;
        pe[opt..opt + 2].copy_from_slice(&PE_MAGIC_64.to_le_bytes());
        pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        if signed {
            let cert_off = 384u32;
            let cert_sz = 16u32;
            pe[opt + 112 + 32..opt + 112 + 36].copy_from_slice(&cert_off.to_le_bytes());
            pe[opt + 112 + 36..opt + 112 + 40].copy_from_slice(&cert_sz.to_le_bytes());
            pe[384..388].copy_from_slice(&cert_sz.to_le_bytes());
            pe[390..392].copy_from_slice(&WIN_CERT_PKCS.to_le_bytes());
        }
        pe
    }

    #[test]
    fn decodes_fuse_wire_grade_and_cve() {
        let mut buf = Vec::new();
        buf.extend_from_slice(ELECTRON_FUSE_SENTINEL);
        // wire version 1, len 8, RunAsNode=0, Cookie=1, NodeOpts=0, Inspect=0, AsarInt=1, OnlyAsar=1, V8=0, File=0
        buf.extend_from_slice(&[1, 8]);
        buf.extend_from_slice(b"01001100");
        buf.extend_from_slice(b"Chrome/130.0.0.0 Electron/39.8.7");

        let rep = scan_electron_fuses_bytes("FakeApp.exe", &buf);
        assert!(rep.found);
        assert_eq!(rep.grade, "A+");
        assert_eq!(rep.electron_version.as_deref(), Some("39.8.7"));
        assert!(rep.version_from_ua);
        assert!(rep.vulnerable_cve_2026_70597);
        assert!(!is_vulnerable_cve_2026_70597("39.8.8"));
        assert!(is_vulnerable_cve_2026_70597("41.2.0"));
        assert!(!is_vulnerable_cve_2026_70597("41.2.1"));
    }

    #[test]
    fn detects_pe_signed_and_unsigned() {
        let unsigned = inspect_binary_signing_bytes("a.exe", &make_pe32plus(false));
        assert_eq!(unsigned.format, "pe");
        assert!(!unsigned.signed);
        assert_eq!(unsigned.signature_count, 0);

        let signed = inspect_binary_signing_bytes("b.exe", &make_pe32plus(true));
        assert_eq!(signed.format, "pe");
        assert!(signed.signed);
        assert_eq!(signed.signature_count, 1);
    }

    #[test]
    fn detects_macho_hardened_runtime_and_entitlements() {
        let xml = b"<?xml version=\"1.0\"?><plist><dict><key>com.apple.security.cs.disable-library-validation</key><true/></dict></plist>";
        let mut cd = vec![0u8; 64];
        cd[0..4].copy_from_slice(&CS_MAGIC_CODE_DIR.to_be_bytes());
        let cd_len = cd.len() as u32;
        cd[4..8].copy_from_slice(&cd_len.to_be_bytes());
        cd[8..12].copy_from_slice(&0x20400u32.to_be_bytes());
        cd[12..16].copy_from_slice(&CS_RUNTIME.to_be_bytes());
        cd[20..24].copy_from_slice(&52u32.to_be_bytes());
        cd[37] = 2; // SHA-256
        cd[48..52].copy_from_slice(&56u32.to_be_bytes());
        cd[52..55].copy_from_slice(b"app");
        cd[56..60].copy_from_slice(b"TEAM");

        let mut ent = vec![0u8; 8 + xml.len()];
        ent[0..4].copy_from_slice(&CS_MAGIC_ENTITLE.to_be_bytes());
        let ent_len = ent.len() as u32;
        ent[4..8].copy_from_slice(&ent_len.to_be_bytes());
        ent[8..].copy_from_slice(xml);

        let cd_off = 12 + 16;
        let ent_off = cd_off + cd.len();
        let sb_len = ent_off + ent.len();
        let mut sb = vec![0u8; sb_len];
        sb[0..4].copy_from_slice(&CS_MAGIC_EMBEDDED_SIG.to_be_bytes());
        sb[4..8].copy_from_slice(&(sb_len as u32).to_be_bytes());
        sb[8..12].copy_from_slice(&2u32.to_be_bytes());
        sb[12..16].copy_from_slice(&CS_SLOT_CODE_DIR.to_be_bytes());
        sb[16..20].copy_from_slice(&(cd_off as u32).to_be_bytes());
        sb[20..24].copy_from_slice(&CS_SLOT_ENTITLE.to_be_bytes());
        sb[24..28].copy_from_slice(&(ent_off as u32).to_be_bytes());
        sb[cd_off..cd_off + cd.len()].copy_from_slice(&cd);
        sb[ent_off..ent_off + ent.len()].copy_from_slice(&ent);

        let mut macho = vec![0u8; 64 + sb.len()];
        macho[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        macho[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes()); // arm64
        macho[12..16].copy_from_slice(&MH_EXECUTE.to_le_bytes());
        macho[16..20].copy_from_slice(&1u32.to_le_bytes());
        macho[20..24].copy_from_slice(&16u32.to_le_bytes());
        macho[32..36].copy_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
        macho[36..40].copy_from_slice(&16u32.to_le_bytes());
        macho[40..44].copy_from_slice(&64u32.to_le_bytes());
        macho[44..48].copy_from_slice(&(sb.len() as u32).to_le_bytes());
        macho[64..].copy_from_slice(&sb);

        let rep = inspect_binary_signing_bytes("App", &macho);
        assert_eq!(rep.format, "macho");
        assert!(rep.signed);
        assert!(rep.hardened_runtime);
        assert_eq!(rep.team_id.as_deref(), Some("TEAM"));
        assert_eq!(rep.signing_id.as_deref(), Some("app"));
        assert_eq!(
            rep.injection_entitlements,
            vec!["com.apple.security.cs.disable-library-validation"]
        );
    }

    proptest! {
        #[test]
        fn never_panics_on_arbitrary_fuse_bytes(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = scan_electron_fuses_bytes("fuzz.bin", &data);
        }

        #[test]
        fn never_panics_on_arbitrary_signing_bytes(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = inspect_binary_signing_bytes("fuzz.bin", &data);
        }
    }
}
