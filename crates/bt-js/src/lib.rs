pub mod advisories;
pub mod ai_surface;
pub mod analyzer;
pub mod bundler;
pub mod forge;
pub mod hints;
pub mod ipc_graph;
pub mod unicode;

pub use advisories::check_known_advisories;
pub use ai_surface::{is_ai_provider_host, scan_ai_and_mcp_surface};
pub use analyzer::{analyze_js_source, JsFileResult};
pub use bundler::{detect_bundlers, detect_inlined_deps};
pub use forge::{parse_electron_forge_config, ForgeConfigAudit};
pub use hints::{
    classify_crypto_algo, extract_banner_components, inspect_webmcp_description, scan_html_content,
};
pub use ipc_graph::build_ipc_bridges;
pub use unicode::scan_hidden_unicode;
