# Changelog

## [0.1.0] - 2026-12-25

Initial release of `bundletrace`:
- Rust workspace (`bt-core`, `bt-ingest`, `bt-js`, `bt-har`, `bt-diff`, `bt-emit`, `bundletrace`) built on pinned `oxc =0.164.0`.
- Bounded offline parsers for web bundles, sourcemaps, Electron `.asar` archives (Chromium Pickle + SHA-256 verification), `.vsix`, CRX2/CRX3 `.crx`, `.zip`, passive `.har` captures, and OpenAPI 3.0/3.1 JSON/YAML specs.
- Static extraction for HTTP/WS/GraphQL endpoints, Next.js Server Actions (`createServerReference`, `Next-Action`), Electron IPC/contextBridge/`BrowserWindow`, WebMCP (`document.modelContext`/`navigator.modelContext` + declarative forms), CycloneDX 1.7 CBOM crypto assets, SaaS-BOM external services, and supply-chain indicators (bidi/tag-plane/variation-selector runs, `process.env` dumps, credential-path references, exfil webhooks).
- Emitters: CycloneDX 1.7 (`SBOM` + `SaaS-BOM` + `CBOM` + `TLP`), OpenAPI 3.1 draft, deterministic CLI/MCP contract (`bundletrace.contract.v1`), SARIF 2.1.0, Markdown, and zero-CDN interactive HTML with inline SVG surface graph.
- Reproducible `n=50` public OSS corpus (`40` Open VSX `.vsix` + `10` npm web bundles, `364.6 MiB`, `4,774` JS files, `10.41 s` wall-clock, `0` errors) and corpus hardening fixes:
  - Fixed multibyte UTF-8 slice boundary panic in banner scanning (`ms-python.python@2026.14.0`).
  - Scoped taint tracking per function/arrow-function body to stop minified variable collisions.
  - Required base64 body bytes for PEM private-key detection and validated external hostnames.
  - Narrowed Unicode findings to bidi overrides, tag-plane smuggling, non-emoji variation-selector runs (`>= 4`), and consecutive zero-width runs (`>= 3`).
- `action.yml`, `npm/` `npx` checksum-verified launcher, CI (Ubuntu + Windows), SLSA release workflow, and GitHub Pages explorer.
