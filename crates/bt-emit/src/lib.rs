pub mod contract;
pub mod cra;
pub mod cyclonedx;
pub mod diff_ci;
pub mod diff_html;
pub mod diff_svg;
pub mod html;
pub mod intoto;
pub mod markdown;
pub mod openapi;
pub mod openvex;
pub mod sarif;
pub mod spdx;

pub use contract::emit_cli_mcp_contract;
pub use cra::emit_cra_markdown;
pub use cyclonedx::emit_cyclonedx_1_7;
pub use diff_ci::{emit_diff_junit, emit_diff_sarif};
pub use diff_html::emit_diff_html;
pub use diff_svg::emit_diff_svg;
pub use html::emit_html;
pub use intoto::{emit_intoto_diff, emit_intoto_scan};
pub use markdown::{emit_diff_markdown, emit_markdown};
pub use openapi::emit_openapi_3_1;
pub use openvex::emit_openvex_0_2;
pub use sarif::emit_sarif_2_1;
pub use spdx::emit_spdx_2_3;

#[cfg(test)]
mod tests {
    use super::*;
    use bt_core::{
        ArtifactKind, ComponentRecord, Confidence, CryptoAsset, EndpointRecord, ExternalService,
        Finding, RouteSource, ScanReport, ScanStats, Severity, ToolMeta,
    };

    fn sample_report() -> ScanReport {
        ScanReport {
            schema_version: "1.0.0".into(),
            tool: ToolMeta::default(),
            generated_at: "2026-12-25T20:00:00Z".into(),
            target: "sample-app".into(),
            artifact_kind: ArtifactKind::WebBundle,
            target_digest_sha256:
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
            components: vec![ComponentRecord {
                name: "react".into(),
                version: Some("19.1.0".into()),
                purl: Some("pkg:npm/react@19.1.0".into()),
                source: "manifest".into(),
                license: Some("MIT".into()),
                file: "package.json".into(),
                sha256: None,
                integrity: None,
                resolved: None,
                has_install_script: false,
                confidence: Confidence::High,
            }],
            endpoints: vec![EndpointRecord {
                id: "ep1".into(),
                method: "POST".into(),
                path_template: "/v1/orders/{id}".into(),
                host: Some("api.example.com".into()),
                scheme: Some("https".into()),
                sources: vec![RouteSource::Fetch, RouteSource::Har],
                auth_schemes: vec!["bearer".into()],
                query_keys: vec!["dryRun".into()],
                body_keys: vec!["qty".into()],
                response_keys: vec!["orderId".into()],
                status_codes: vec![200],
                locations: vec![],
                confidence: Confidence::High,
                seen_in_bundle: true,
                seen_in_har: true,
                seen_in_openapi: false,
            }],
            ipc_channels: vec![],
            ipc_bridges: vec![],
            webmcp_tools: vec![],
            server_actions: vec![],
            crypto_assets: vec![CryptoAsset {
                id: "ca1".into(),
                algorithm: "MD5".into(),
                primitive: "hash".into(),
                key_length: Some(128),
                is_weak: true,
                pqc_status: "vulnerable".into(),
                file: "app.js".into(),
                line: 4,
                col: 1,
                note: "deprecated".into(),
            }],
            external_services: vec![ExternalService {
                host: "api.example.com".into(),
                scheme: "https".into(),
                category: "api".into(),
                endpoint_count: 1,
                sample_paths: vec!["/v1/orders/{id}".into()],
                sources: vec!["bundle".into(), "har".into()],
            }],
            bundlers: vec![],
            native_binaries: vec![],
            electron_binary: None,
            extension: None,
            findings: vec![Finding {
                id: "BT-CRYPTO-001-123".into(),
                rule_id: "BT-CRYPTO-001".into(),
                title: "Weak hash </script><!-- xss".into(),
                severity: Severity::High,
                confidence: Confidence::High,
                category: "cryptography".into(),
                cwe: Some("CWE-327".into()),
                owasp_api: None,
                file: "app.js".into(),
                line: 4,
                col: 1,
                snippet: "MD5".into(),
                message: "Deprecated MD5".into(),
                remediation: "Use SHA-256".into(),
                taint_chain: None,
                fingerprint: "fp1".into(),
            }],
            stats: ScanStats::default(),
            vex_assessments: vec![],
            limitations: vec!["demo limit".into()],
        }
    }

    #[test]
    fn emits_cyclonedx_1_7_with_sbom_saas_and_cbom() {
        let doc = emit_cyclonedx_1_7(&sample_report(), "amber");
        assert_eq!(doc["bomFormat"], "CycloneDX");
        assert_eq!(doc["specVersion"], "1.7");
        assert_eq!(doc["metadata"]["distributionConstraints"]["tlp"], "AMBER");
        assert_eq!(doc["services"].as_array().unwrap().len(), 1);
        let comps = doc["components"].as_array().unwrap();
        assert!(comps
            .iter()
            .any(|c| c["type"] == "library" && c["name"] == "react"));
        assert!(comps
            .iter()
            .any(|c| c["type"] == "cryptographic-asset" && c["name"] == "MD5"));
    }

    #[test]
    fn emits_openapi_contract_sarif_and_escaped_html() {
        let r = sample_report();
        let oa = emit_openapi_3_1(&r);
        assert_eq!(oa["openapi"], "3.1.0");
        assert!(oa["paths"]["/v1/orders/{id}"]["post"].is_object());

        let ct = emit_cli_mcp_contract(&r);
        assert_eq!(ct["contractVersion"], "bundletrace.contract.v1");
        assert_eq!(ct["toolCount"], 1);

        let sf = emit_sarif_2_1(&r);
        assert_eq!(sf["version"], "2.1.0");
        assert_eq!(sf["runs"][0]["results"].as_array().unwrap().len(), 1);
        assert!(
            sf["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["tags"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t == "security")
        );

        let html = emit_html(&r);
        assert!(html.contains("bundletrace"));
        assert!(!html.contains("Weak hash </script>"));
        assert!(html.contains("<\\/script>"));
        assert!(html.contains("<\\!--"));

        let cra = emit_cra_markdown(&r);
        assert!(cra.contains("EU CRA Technical Readiness Evidence Snapshot"));
        assert!(cra.contains("does not constitute legal certification"));

        let spdx = emit_spdx_2_3(&r);
        assert_eq!(spdx["spdxVersion"], "SPDX-2.3");
        assert_eq!(spdx["dataLicense"], "CC0-1.0");
        assert_eq!(spdx["packages"].as_array().unwrap().len(), 2);

        let ov = emit_openvex_0_2(&r);
        assert_eq!(ov["@context"], "https://openvex.dev/ns/v0.2.0");
        assert_eq!(ov["author"], "bundletrace");
    }
}
