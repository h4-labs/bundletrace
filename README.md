# bundletrace

[![CI](https://github.com/h4-labs/bundletrace/actions/workflows/ci.yml/badge.svg)](https://github.com/h4-labs/bundletrace/actions/workflows/ci.yml)

Offline, deterministic Rust analyzer built on `oxc` (`0.164.0`) that inspects packaged client artifacts — minified web bundles (`dist/`, sourcemaps), Electron `.asar` archives, VS Code `.vsix` / Chrome `.crx` extensions, and passive `.har` captures — without executing scanned code or calling any LLM.

Existing scanners break on packaged JS artifacts: `Syft` skips code-inlined dependencies inside webpack/Vite bundles, `cdxgen` loses exact versions when lockfiles are absent, and `Semgrep` loses scope context on single-line minified files while requiring manual archive unpacking. `bundletrace` unpacks and parses these artifacts in a single native binary and emits CycloneDX 1.7 (SBOM + SaaS-BOM + CBOM), OpenAPI 3.1 drafts, typed read-only CLI/MCP contracts, SARIF 2.1.0, Markdown, and zero-CDN HTML reports.

## What It Analyzes

| Surface | Extracted / Checked | Rules |
|---|---|---|
| **Web / Vite / webpack / Next.js** | `fetch`, `axios`, `ky`, XHR, `WebSocket`, `EventSource`, GraphQL, Next.js RSC Server Actions (`createServerReference`, `Next-Action`), inline `<script>` & sourcemaps | `BT-MAP-001`, `BT-HTML-CSP-001`, `BT-SC-PLAINTEXT-001`, `BT-SC-RAWIP-001` |
| **Electron (`.asar` & unpacked apps)** | Native Chromium Pickle header reader (bounds-checked, SHA-256 verified), `BrowserWindow` isolation flags, `contextBridge` ↔ `ipcRenderer` ↔ `ipcMain`, scoped intra-procedural taint into `exec`/`spawn`/`fs`/`shell`/`eval`/`innerHTML` | `BT-ELECTRON-001..005`, `BT-IPC-001..002`, `BT-TAINT-EXEC/EVAL/FS/SHELL/XSS-001` |
| **WebMCP (W3C draft)** | Imperative `document.modelContext` / `navigator.modelContext` (`registerTool`, `provideContext`) and declarative `<form toolname=...>` tools; schema SHA-256 drift detection | `BT-WEBMCP-001`, `BT-WEBMCP-002` |
| **Extensions (`.vsix` / `.crx`) & Supply Chain** | Safe CRX2/CRX3 + ZIP reader (zip-slip, symlink, ratio & streaming-size guards), `activationEvents`, lifecycle scripts, CSP, bidi/tag-plane/variation-selector runs, credential-path literals, `process.env` dumps, webhooks | `BT-EXT-001..003`, `BT-SC-UNICODE-001`, `BT-SC-ENVDUMP-001`, `BT-SC-CREDREAD-001`, `BT-SC-WEBHOOK-001`, `BT-SEC-001..002` |
| **Cryptography (CBOM)** | Node `crypto` / WebCrypto algorithm classification, weak primitives (`MD5`, `SHA-1`, `RC4`, `DES`, ECB, deprecated `createCipher`), PQC migration status | `BT-CRYPTO-001` |
| **Passive HAR & OpenAPI Reconciliation** | Redacts auth headers, cookies, userinfo, and secret query values; aligns `Bundle ↔ HAR ↔ OpenAPI` across `{id}`/`{uuid}`/`{param}` styles to flag Shadow APIs and Ghost routes | `BT-HAR-001..005`, `BT-API-SHADOW-001`, `BT-API-GHOST-001` |

## Install

```bash
# From release binary via npx launcher (verifies SHA256SUMS.txt)
npx bundletrace version

# Build from source (Rust >= 1.88)
cargo install --path crates/bundletrace
```

## Quick Start

```bash
# Offline synthetic demo (in-memory ASAR + HAR + OpenAPI)
bundletrace demo

# Scan a web bundle, Electron .asar, .vsix, or .crx with optional HAR + OpenAPI
bundletrace scan tests/fixtures/sample-app \
  --har tests/fixtures/sample.har \
  --openapi tests/fixtures/openapi.yaml \
  --format json --out report.json \
  --log-format json --log-level info

# Re-export without re-scanning
bundletrace export report.json --format cyclonedx --tlp AMBER --out bom.cdx.json
bundletrace export report.json --format openapi --out openapi.json
bundletrace export report.json --format contract --out contract.json
bundletrace export report.json --format sarif --out report.sarif
bundletrace export report.json --format html --out report.html

# Gate CI on Shadow APIs or release-to-release surface regressions
bundletrace reconcile ./dist --har capture.har --openapi openapi.yaml --fail-on high
bundletrace diff before.json after.json --format markdown --fail-on high
```

### Sample `bundletrace demo` Output

```text
bundletrace 0.1.0 — offline synthetic demo (zero network, zero LLM)

TARGET        : synthetic-demo.asar (electron-asar)
INVENTORY     : 3 components · 3 endpoints · 1 IPC · 1 WebMCP · 1 Server Actions · 1 crypto
RECONCILIATION: 1 matched · 1 shadow APIs · 1 ghost routes

SEVERITY  RULE                 CONFIDENCE   TITLE
------------------------------------------------------------------------------
CRITICAL  BT-ELECTRON-001      high         Unsafe Electron BrowserWindow webPreferences
CRITICAL  BT-TAINT-EXEC-001    high         Tainted input reaches command execution sink
HIGH      BT-API-SHADOW-001    high         Shadow API observed in HAR but missing from OpenAPI
HIGH      BT-CRYPTO-001        high         Weak or deprecated cryptographic algorithm
HIGH      BT-ELECTRON-002      high         Unsafe Electron BrowserWindow webPreferences
HIGH      BT-WEBMCP-001        high         Suspicious instruction or hidden Unicode in WebMCP tool description
MEDIUM    BT-IPC-001           heuristic    Electron IPC handler lacks sender and input validation hints
MEDIUM    BT-WEBMCP-002        heuristic    Destructive WebMCP tool lacks explicit confirmation hint
LOW       BT-API-GHOST-001     high         Undocumented route present in client bundle
```

## GitHub Actions

```yaml
- uses: actions/checkout@v4
- uses: h4-labs/bundletrace@v0.1.0
  with:
    target: "dist/"
    format: sarif
    output: bundletrace.sarif
    fail-on: high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: bundletrace.sarif
```

## Empirical Corpus (`n=50`, 2026-12-25)

- [Interactive Corpus Explorer](https://h4-labs.github.io/bundletrace/) · [Report](docs/corpus-2026-12.md) · [Summary JSON](docs/corpus_2026-12.json) · [CSV.gz](docs/corpus_2026-12.csv.gz)
- Reproducible offline sweep of **40 Open VSX `.vsix` extensions + 10 minified npm web bundles** (**`364.6 MiB`**, **`4,774` JS files**) scanned in **`10.41 s` total wall-clock** (`0` errors, `0` panics; `35.0 MiB/s`).
- Hardening against this corpus caught and fixed a real UTF-8 char-boundary panic on `ms-python.python@2026.14.0`, cross-function taint collisions in minified webpack bundles (`bierner.markdown-mermaid` `19 -> 0` high FPs, `saoudrizwan.claude-dev` `54 -> 2`), bare PEM-header false positives, and placeholder domains in SaaS-BOM hosts.

## Workspace Layout

- `crates/bt-core` — canonical report schema, limits, secret redaction, host classification, structured stderr logger
- `crates/bt-ingest` — bounded ASAR, CRX2/CRX3/ZIP, sourcemap, `package.json`, `package-lock.json`, and browser `manifest.json` parsers
- `crates/bt-js` — `oxc_parser`/`oxc_semantic` (`=0.164.0`) analyzer, function-scoped taint tracking, WebMCP/RSC/IPC/CBOM/Unicode checks
- `crates/bt-har` — passive HAR parser with secret scrubbing and OpenAPI 3.0/3.1 JSON/YAML loader
- `crates/bt-diff` — `Bundle <-> HAR <-> OpenAPI` reconciliation and release-to-release surface drift
- `crates/bt-emit` — CycloneDX 1.7, OpenAPI 3.1, CLI/MCP contract, SARIF 2.1.0, Markdown, and zero-CDN HTML emitters
- `crates/bundletrace` — CLI binary (`scan`, `reconcile`, `diff`, `export`, `demo`, `version`)
- `npm/` — `npx` launcher verifying release `SHA256SUMS.txt`

## Exit Codes & Logging

- `0` — completed cleanly (no findings at/above `--fail-on`)
- `1` — threshold exceeded (`--fail-on`)
- `2` — usage, IO, or parse failure
- Logs write strictly to `stderr` (`--log-format text|json --log-level error|warn|info|debug`) so `stdout` stays valid machine output.

## Design Decisions & Known Limitations

- **Intra-procedural analysis only:** taint is intentionally isolated per function/arrow-function body so minified variable names (`t`, `n`, `r`, `e`) do not collide across unrelated modules. Cross-function and cross-bundle dynamic dispatch flows are not tracked.
- **No dynamic execution or network probing:** `bundletrace` never runs scanned JS and never contacts discovered URLs. Passive HAR captures only reflect exercised routes.
- **Heuristic signals require review:** `BT-SC-UNICODE-001`, `BT-SC-CREDREAD-001`, `BT-SC-ENVDUMP-001`, and `BT-EXT-001` flag patterns that also appear legitimately in terminal/i18n Unicode tables, config loaders, or language-server wrappers.
- **Dependency recovery without lockfiles:** bundled library names recovered from banners (`source: "banner"`) are marked `heuristic` and may miss heavily stripped or tree-shaken libraries.
- **CycloneDX 1.7 CBOM scope:** classifies literal algorithm names and Node/WebCrypto API calls; it does not prove key lengths generated dynamically at runtime or certify full EU CRA legal compliance.
- **WebMCP draft status:** `document.modelContext` / `navigator.modelContext` and declarative `<form toolname=...>` reflect the W3C Community Group draft and may evolve.

## Verify Locally

```bash
export CARGO_TARGET_DIR=/tmp/bundletrace-target
cargo test --workspace
cargo build --release --bin bundletrace
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
