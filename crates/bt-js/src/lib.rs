pub mod advisories;
pub mod ai_surface;
pub mod analyzer;
pub mod bundler;
pub mod forge;
pub mod hints;
pub mod ipc_graph;
pub mod supply_chain;
pub mod unicode;

pub use advisories::{
    assess_advisories_with_vex, check_known_advisories, load_offline_osv_advisories,
};
pub use ai_surface::{is_ai_provider_host, scan_ai_and_mcp_surface};
pub use analyzer::{analyze_js_source, JsFileResult};
pub use bundler::{detect_bundlers, detect_inlined_deps};
pub use forge::{parse_electron_forge_config, ForgeConfigAudit};
pub use hints::{
    classify_crypto_algo, extract_banner_components, inspect_webmcp_description, scan_html_content,
};
pub use ipc_graph::build_ipc_bridges;
pub use supply_chain::{analyze_lifecycle_script, scan_obfuscation_indicators};
pub use unicode::scan_hidden_unicode;
