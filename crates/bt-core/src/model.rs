use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

pub const SCHEMA_VERSION: &str = "1.0.0";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolMeta {
    pub name: String,
    pub version: String,
    pub engine: String,
}

impl Default for ToolMeta {
    fn default() -> Self {
        Self {
            name: "bundletrace".to_string(),
            version: TOOL_VERSION.to_string(),
            engine: "oxc-0.164.0".to_string(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArtifactKind {
    WebBundle,
    ElectronAsar,
    VsixExtension,
    CrxExtension,
    HarCapture,
    OpenApiSpec,
    Mixed,
}

impl fmt::Display for ArtifactKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            ArtifactKind::WebBundle => "web-bundle",
            ArtifactKind::ElectronAsar => "electron-asar",
            ArtifactKind::VsixExtension => "vsix-extension",
            ArtifactKind::CrxExtension => "crx-extension",
            ArtifactKind::HarCapture => "har-capture",
            ArtifactKind::OpenApiSpec => "openapi-spec",
            ArtifactKind::Mixed => "mixed",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low | Severity::Info => "note",
        }
    }
}

impl FromStr for Severity {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" => Ok(Severity::Info),
            "low" => Ok(Severity::Low),
            "medium" | "med" => Ok(Severity::Medium),
            "high" => Ok(Severity::High),
            "critical" | "crit" => Ok(Severity::Critical),
            other => Err(format!(
                "invalid severity '{other}' (expected info|low|medium|high|critical)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    High,
    Heuristic,
}

impl Confidence {
    pub fn meets(self, min: Confidence) -> bool {
        matches!(
            (self, min),
            (Confidence::High, _) | (Confidence::Heuristic, Confidence::Heuristic)
        )
    }
}

impl FromStr for Confidence {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "high" => Ok(Confidence::High),
            "heuristic" | "low" => Ok(Confidence::Heuristic),
            other => Err(format!(
                "invalid confidence '{other}' (expected high|heuristic)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RouteSource {
    Fetch,
    Axios,
    Ky,
    Xhr,
    WebSocket,
    EventSource,
    Graphql,
    NextServerAction,
    Har,
    OpenApi,
    StringLiteral,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SourceLocation {
    pub file: String,
    pub line: u32,
    pub col: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointRecord {
    pub id: String,
    pub method: String,
    pub path_template: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    pub sources: Vec<RouteSource>,
    pub auth_schemes: Vec<String>,
    pub query_keys: Vec<String>,
    pub body_keys: Vec<String>,
    pub response_keys: Vec<String>,
    pub status_codes: Vec<u16>,
    pub locations: Vec<SourceLocation>,
    pub confidence: Confidence,
    pub seen_in_bundle: bool,
    pub seen_in_har: bool,
    pub seen_in_openapi: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IpcDirection {
    Expose,
    Invoke,
    Send,
    SendSync,
    Handle,
    On,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcChannel {
    pub channel: String,
    pub direction: IpcDirection,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bridge_name: Option<String>,
    pub file: String,
    pub line: u32,
    pub col: u32,
    pub has_sender_check: bool,
    pub has_validation_hint: bool,
    #[serde(default = "default_true")]
    pub has_payload_arg: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sink_hints: Vec<String>,
    pub confidence: Confidence,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcBridge {
    pub channel: String,
    pub status: String,
    pub callers: Vec<SourceLocation>,
    pub handlers: Vec<SourceLocation>,
    pub has_sender_check: bool,
    pub has_validation_hint: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sink_hints: Vec<String>,
    pub taint_confirmed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebMcpTool {
    pub name: String,
    pub description_preview: String,
    pub api_flavor: String,
    pub input_schema_keys: Vec<String>,
    pub has_read_only_hint: bool,
    pub has_destructive_hint: bool,
    pub has_confirmation_hint: bool,
    pub suspicious_indicators: Vec<String>,
    pub schema_sha256: String,
    pub file: String,
    pub line: u32,
    pub col: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerActionRecord {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub export_name: Option<String>,
    pub file: String,
    pub line: u32,
    pub col: u32,
    pub mechanism: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CryptoAsset {
    pub id: String,
    pub algorithm: String,
    pub primitive: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_length: Option<u32>,
    pub is_weak: bool,
    pub pqc_status: String,
    pub file: String,
    pub line: u32,
    pub col: u32,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalService {
    pub host: String,
    pub scheme: String,
    pub category: String,
    pub endpoint_count: usize,
    pub sample_paths: Vec<String>,
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentRecord {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    pub file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_install_script: bool,
    pub confidence: Confidence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VexStatus {
    Affected,
    NotAffected,
    UnderInvestigation,
}

impl VexStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            VexStatus::Affected => "affected",
            VexStatus::NotAffected => "not_affected",
            VexStatus::UnderInvestigation => "under_investigation",
        }
    }

    pub fn cyclonedx_state(self) -> &'static str {
        match self {
            VexStatus::Affected => "exploitable",
            VexStatus::NotAffected => "not_affected",
            VexStatus::UnderInvestigation => "in_triage",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VexAssessment {
    pub vuln_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwe: Option<String>,
    pub component: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    pub severity: Severity,
    pub status: VexStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub justification: Option<String>,
    pub impact_statement: String,
    pub fixed_version: String,
    pub source_file: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub category: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owasp_api: Option<String>,
    pub file: String,
    pub line: u32,
    pub col: u32,
    pub snippet: String,
    pub message: String,
    pub remediation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub taint_chain: Option<Vec<String>>,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExtensionMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_version: Option<u32>,
    pub permissions: Vec<String>,
    pub host_permissions: Vec<String>,
    pub activation_events: Vec<String>,
    pub content_script_matches: Vec<String>,
    pub has_csp: bool,
    pub csp_issues: Vec<String>,
    pub has_wildcard_activation: bool,
    pub has_startup_activation: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanStats {
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub js_files_parsed: usize,
    pub parse_errors: usize,
    pub har_entries_parsed: usize,
    pub bytes_scanned: u64,
    pub duration_ms: u64,
    pub truncated: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElectronFuseEntry {
    pub index: usize,
    pub name: String,
    pub raw: u8,
    pub state: String, // DISABLED | ENABLED | REMOVED | INHERIT | UNKNOWN
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElectronFuseAudit {
    pub binary_path: String,
    pub found: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_version: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_length: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub electron_version: Option<String>,
    pub version_from_ua: bool,
    pub vulnerable_cve_2026_70597: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fuses: Vec<ElectronFuseEntry>,
    pub grade: String, // A+ | A | B | C | D | F | N/A
    pub slice_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinarySigningAudit {
    pub binary_path: String,
    pub format: String, // pe | macho | elf | unknown
    pub signed: bool,
    pub adhoc: bool,
    pub hardened_runtime: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arches: Vec<String>,
    pub signature_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub injection_entitlements: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElectronBinaryAudit {
    pub fuses: ElectronFuseAudit,
    pub signing: BinarySigningAudit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub schema_version: String,
    pub tool: ToolMeta,
    pub generated_at: String,
    pub target: String,
    pub artifact_kind: ArtifactKind,
    pub target_digest_sha256: String,
    pub components: Vec<ComponentRecord>,
    pub endpoints: Vec<EndpointRecord>,
    pub ipc_channels: Vec<IpcChannel>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipc_bridges: Vec<IpcBridge>,
    pub webmcp_tools: Vec<WebMcpTool>,
    pub server_actions: Vec<ServerActionRecord>,
    pub crypto_assets: Vec<CryptoAsset>,
    pub external_services: Vec<ExternalService>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bundlers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub native_binaries: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub electron_binary: Option<ElectronBinaryAudit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension: Option<ExtensionMetadata>,
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vex_assessments: Vec<VexAssessment>,
    pub stats: ScanStats,
    pub limitations: Vec<String>,
}

impl ScanReport {
    pub fn max_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }

    pub fn severity_counts(&self) -> [usize; 5] {
        let mut c = [0usize; 5];
        for f in &self.findings {
            c[f.severity as usize] += 1;
        }
        c
    }

    pub fn default_limitations() -> Vec<String> {
        vec![
            "Static analysis is intra-procedural within each parsed module; cross-bundle runtime dynamic imports and obfuscated computed property chains may be missed.".to_string(),
            "Bundled dependency recovery without lockfiles or package.json relies on banner comments, sourcemap sources, and known signatures and is marked heuristic.".to_string(),
            "Minified bundles may omit meaningful variable names; findings rely on AST structure, scope resolution, and explicit API/sink calls.".to_string(),
            "Passive HAR analysis only inspects captured traffic; it never probes live endpoints or validates server-side authorization enforcement.".to_string(),
            "WebMCP (document.modelContext / navigator.modelContext) follows the W3C Community Group draft and may evolve.".to_string(),
        ]
    }
}
