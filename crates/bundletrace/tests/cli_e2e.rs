use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_bundletrace"))
}

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures")
}

#[test]
fn end_to_end_scan_reconcile_diff_html_and_audit_cve() {
    let tmp = std::env::temp_dir().join(format!("bt_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let app = fixture_dir().join("sample-app");
    let har = fixture_dir().join("sample.har");
    let oa = fixture_dir().join("openapi.yaml");
    let rep_path = tmp.join("report.json");
    let diff_html = tmp.join("diff.html");

    let out = Command::new(bin())
        .args([
            "scan",
            app.to_str().unwrap(),
            "--har",
            har.to_str().unwrap(),
            "--openapi",
            oa.to_str().unwrap(),
            "--format",
            "json",
            "--out",
            rep_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let text = fs::read_to_string(&rep_path).unwrap();
    assert!(!text.contains("synthetic_sig_value_12345"));
    assert!(!text.contains("synthetic-key-never-emitted"));
    let parsed: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(parsed["schema_version"], "1.0.0");
    assert!(parsed["endpoints"].as_array().unwrap().len() >= 2);

    // Export CycloneDX 1.7
    let cdx = Command::new(bin())
        .args([
            "export",
            rep_path.to_str().unwrap(),
            "--format",
            "cyclonedx",
            "--tlp",
            "GREEN",
        ])
        .output()
        .unwrap();
    assert!(cdx.status.success());
    let cdx_json: Value = serde_json::from_slice(&cdx.stdout).unwrap();
    assert_eq!(cdx_json["specVersion"], "1.7");
    assert_eq!(
        cdx_json["metadata"]["distributionConstraints"]["tlp"],
        "GREEN"
    );

    // Export EU CRA technical readiness snapshot
    let cra = Command::new(bin())
        .args(["export", rep_path.to_str().unwrap(), "--format", "cra"])
        .output()
        .unwrap();
    assert!(cra.status.success());
    let cra_md = String::from_utf8(cra.stdout).unwrap();
    assert!(cra_md.contains("Annex I, Part II (1)"));
    assert!(cra_md.contains("does not constitute legal certification"));

    // Diff two synthetic reports into HTML
    let app_v2 = tmp.join("sample-v2");
    fs::create_dir_all(&app_v2).unwrap();
    fs::write(
        app_v2.join("package.json"),
        r#"{"name":"next-app","version":"1.0.0","dependencies":{"next":"15.5.6","react-server-dom-webpack":"19.1.1"}}"#,
    )
    .unwrap();
    fs::write(
        app_v2.join("app.js"),
        r#"fetch("https://api.openai.com/v1/chat/completions", { method: "POST" });"#,
    )
    .unwrap();

    let diff_out = Command::new(bin())
        .args([
            "diff",
            rep_path.to_str().unwrap(),
            app_v2.to_str().unwrap(),
            "--format",
            "html",
            "--out",
            diff_html.to_str().unwrap(),
            "--fail-on",
            "critical",
        ])
        .output()
        .unwrap();
    assert_eq!(
        diff_out.status.code(),
        Some(1),
        "expected critical CVE regression to exit 1"
    );
    let html = fs::read_to_string(&diff_html).unwrap();
    assert!(html.contains("bundletrace release diff"));
    assert!(html.contains("api.openai.com"));

    // audit-cve catches exact CVE-2025-55182 & CVE-2025-66478 offline
    let cve_out = Command::new(bin())
        .args([
            "audit-cve",
            app_v2.to_str().unwrap(),
            "--fail-on",
            "critical",
        ])
        .output()
        .unwrap();
    assert_eq!(cve_out.status.code(), Some(1));
    let cve_json: Value = serde_json::from_slice(&cve_out.stdout).unwrap();
    assert_eq!(cve_json["advisoriesMatched"], 2);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn end_to_end_unified_2layer_electron_dir_scan() {
    let tmp = std::env::temp_dir().join(format!("bt_e2e_2layer_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let res_dir = tmp.join("resources");
    fs::create_dir_all(&res_dir).unwrap();

    // Synthetic unsigned PE32+ Electron host binary with RunAsNode=1, AsarInt=0, OnlyAsar=0, Electron/39.8.7.
    let mut exe = vec![0u8; 4096];
    exe[0..2].copy_from_slice(b"MZ");
    exe[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    exe[0x40..0x44].copy_from_slice(b"PE\0\0");
    exe[0x40 + 20..0x40 + 22].copy_from_slice(&240u16.to_le_bytes());
    let opt = 0x40 + 24;
    exe[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
    exe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    let sentinel = bt_ingest::ELECTRON_FUSE_SENTINEL;
    let foff = 512;
    exe[foff..foff + sentinel.len()].copy_from_slice(sentinel);
    exe[foff + sentinel.len()..foff + sentinel.len() + 10].copy_from_slice(b"\x01\x0810110001");
    let ua = b"Chrome/130.0.0.0 Electron/39.8.7";
    exe[1024..1024 + ua.len()].copy_from_slice(ua);
    fs::write(tmp.join("FakeApp.exe"), &exe).unwrap();

    // Synthetic app.asar with nodeIntegration: true.
    let asar = bt_ingest::build_synthetic_asar(&[(
        "main.js",
        br#"const { BrowserWindow } = require('electron'); new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false } });"#,
    )]);
    fs::write(res_dir.join("app.asar"), asar).unwrap();

    let out = Command::new(bin())
        .args(["scan", tmp.to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rep: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(rep["electron_binary"]["fuses"]["found"], true);
    assert_eq!(
        rep["electron_binary"]["fuses"]["electron_version"],
        "39.8.7"
    );
    assert_eq!(
        rep["electron_binary"]["fuses"]["vulnerable_cve_2026_70597"],
        true
    );
    assert_eq!(rep["electron_binary"]["signing"]["format"], "pe");
    assert_eq!(rep["electron_binary"]["signing"]["signed"], false);
    let rules: Vec<&str> = rep["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["rule_id"].as_str())
        .collect();
    assert!(rules.contains(&"BT-FUSE-001"), "missing BT-FUSE-001: {rules:?}");
    assert!(rules.contains(&"BT-FUSE-004"), "missing BT-FUSE-004: {rules:?}");
    assert!(rules.contains(&"BT-FUSE-CVE-001"), "missing BT-FUSE-CVE-001: {rules:?}");
    assert!(rules.contains(&"BT-SIGN-001"), "missing BT-SIGN-001: {rules:?}");
    assert!(rules.contains(&"BT-2LAYER-001"), "missing BT-2LAYER-001: {rules:?}");

    // Ensure SARIF export works cleanly with Layer-1 & 2-layer findings.
    let sarif_out = Command::new(bin())
        .args(["scan", tmp.to_str().unwrap(), "--format", "sarif"])
        .output()
        .unwrap();
    assert!(sarif_out.status.success());
    let sarif: Value = serde_json::from_slice(&sarif_out.stdout).unwrap();
    assert_eq!(sarif["version"], "2.1.0");

    let _ = fs::remove_dir_all(&tmp);
}
