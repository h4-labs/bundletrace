use bt_core::redact::sha256_hex;
use bt_core::ScanReport;
use serde_json::{json, Value};
use std::collections::BTreeSet;

fn spdx_safe_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    if out.is_empty() {
        "pkg".to_string()
    } else {
        out
    }
}

pub(crate) fn is_valid_spdx_simple(lic: &str) -> bool {
    matches!(
        lic.trim(),
        "MIT"
            | "ISC"
            | "Apache-2.0"
            | "BSD-2-Clause"
            | "BSD-3-Clause"
            | "BSD-3-Clause-Clear"
            | "0BSD"
            | "Unlicense"
            | "CC0-1.0"
            | "CC-BY-3.0"
            | "CC-BY-4.0"
            | "MPL-2.0"
            | "EPL-1.0"
            | "EPL-2.0"
            | "GPL-2.0-only"
            | "GPL-2.0-or-later"
            | "GPL-3.0-only"
            | "GPL-3.0-or-later"
            | "LGPL-2.1-only"
            | "LGPL-2.1-or-later"
            | "LGPL-3.0-only"
            | "LGPL-3.0-or-later"
            | "AGPL-3.0-only"
            | "AGPL-3.0-or-later"
            | "Python-2.0"
            | "BlueOak-1.0.0"
            | "Zlib"
            | "WTFPL"
            | "Artistic-2.0"
            | "OpenSSL"
            | "MIT-0"
            | "PostgreSQL"
            | "JSON"
            | "PSF-2.0"
            | "UPL-1.0"
            | "Unicode-DFS-2016"
            | "Unicode-3.0"
            | "AFL-2.1"
            | "AFL-3.0"
            | "BSL-1.0"
            | "MITNFA"
            | "NCSA"
            | "OFL-1.1"
    )
}

/// Emit an SPDX 2.3 JSON SBOM suitable for EU CRA technical documentation and enterprise ingestion.
pub fn emit_spdx_2_3(report: &ScanReport) -> Value {
    let ns_slug = spdx_safe_id(&report.target);
    let digest_short = &report.target_digest_sha256[..report.target_digest_sha256.len().min(16)];
    let root_id = "SPDXRef-Root".to_string();

    let mut packages = vec![json!({
        "name": report.target,
        "SPDXID": root_id,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": false,
        "checksums": [{
            "algorithm": "SHA256",
            "checksumValue": report.target_digest_sha256
        }],
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION"
    })];

    let mut relationships = vec![json!({
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": root_id
    })];

    let mut seen_comp = BTreeSet::new();
    let mut used_ids = BTreeSet::new();
    used_ids.insert(root_id.clone());

    for c in &report.components {
        let key = format!(
            "{}|{}|{}",
            c.name,
            c.version.as_deref().unwrap_or(""),
            c.source
        );
        if !seen_comp.insert(key) {
            continue;
        }
        let hash12 = &sha256_hex(
            format!(
                "{}:{}:{}:{}",
                c.name,
                c.version.as_deref().unwrap_or(""),
                c.source,
                c.file
            )
            .as_bytes(),
        )[..12];
        let mut spdx_id = format!("SPDXRef-Pkg-{hash12}");
        if !used_ids.insert(spdx_id.clone()) {
            let mut idx = 2u32;
            loop {
                let cand = format!("SPDXRef-Pkg-{hash12}-{idx}");
                if used_ids.insert(cand.clone()) {
                    spdx_id = cand;
                    break;
                }
                idx += 1;
            }
        }
        let lic_declared = match c.license.as_deref() {
            Some(raw) if is_valid_spdx_simple(raw) => raw.trim().to_string(),
            _ => "NOASSERTION".to_string(),
        };
        let mut pkg = json!({
            "name": c.name,
            "SPDXID": spdx_id,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": false,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": lic_declared,
            "comment": format!("source={}, file={}", c.source, c.file)
        });
        if let Some(v) = &c.version {
            pkg["versionInfo"] = Value::String(v.clone());
        }
        if let Some(sha) = &c.sha256 {
            if sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                pkg["checksums"] = json!([{
                    "algorithm": "SHA256",
                    "checksumValue": sha.to_ascii_lowercase()
                }]);
            }
        }
        if let Some(purl) = &c.purl {
            pkg["externalRefs"] = json!([{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": purl
            }]);
        }
        relationships.push(json!({
            "spdxElementId": root_id,
            "relationshipType": "CONTAINS",
            "relatedSpdxElement": spdx_id
        }));
        packages.push(pkg);
    }

    json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": report.target,
        "documentNamespace": format!("https://github.com/h4-labs/bundletrace/spdx/{ns_slug}-{digest_short}"),
        "creationInfo": {
            "created": report.generated_at,
            "creators": [
                format!("Tool: {}-{}", report.tool.name, report.tool.version)
            ],
            "licenseListVersion": "3.25"
        },
        "packages": packages,
        "relationships": relationships
    })
}
