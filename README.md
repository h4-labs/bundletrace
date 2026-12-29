# bundletrace

[![CI](https://github.com/h4-labs/bundletrace/actions/workflows/ci.yml/badge.svg)](https://github.com/h4-labs/bundletrace/actions/workflows/ci.yml)

Offline, deterministic Rust analyzer built on `oxc` (`0.164.0`) that inspects packaged client artifacts — minified web bundles (`dist/`, sourcemaps), Electron `.asar` archives, VS Code `.vsix` / Chrome `.crx` extensions, and passive `.har` captures — without executing scanned code or calling any LLM.

Existing scanners break on packaged JS artifacts: `Syft` skips code-inlined dependencies inside webpack/Vite bundles, `cdxgen` loses exact versions when lockfiles are absent, and `Semgrep` loses scope context on single-line minified files while requiring manual archive unpacking. `bundletrace` unpacks and parses these artifacts in a single native binary and emits CycloneDX 1.7 (SBOM + SaaS-BOM + CBOM), OpenAPI 3.1 drafts, typed read-only CLI/MCP contracts, SARIF 2.1.0, Markdown, and zero-CDN HTML reports.

## What It Analyzes

| Surface | Extracted / Checked | Rules |
|---|---|---|
| **Web / Vite / webpack / esbuild / Next.js** | `fetch`, `axios`, `ky`, XHR, `WebSocket`, `EventSource`, GraphQL, Next.js RSC Server Actions (`createServerReference`, `Next-Action`), inline `<script>`, sourcemaps, bundler & inlined-dependency fingerprinting | `BT-MAP-001`, `BT-HTML-CSP-001`, `BT-SC-PLAINTEXT-001`, `BT-SC-RAWIP-001` |
| **Electron (`.asar`, host binaries, unpacked apps & pre-build config)** | Streaming Fuse v1 scanner (`CVE-2026-70597`, grade `A+`–`F`), pre-build `package.json` (`build.electronFuses` & `config.forge`), `electron-builder.{yml,yaml,json}`, and Electron Forge `forge.config.{js,ts,cjs,mjs}` AST fuse + version auditing, PE32/PE32+ Authenticode & Mach-O `LC_CODE_SIGNATURE`/Hardened Runtime/entitlements, native Chromium Pickle ASAR reader (bounds-checked, SHA-256 verified), `BrowserWindow` isolation flags, `contextBridge` ↔ `ipcRenderer` ↔ `ipcMain`, cross-file IPC bridges (`BT-IPC-003`), closure-aware intra-procedural taint, and unified 2-layer correlation | `BT-FUSE-001..007`, `BT-FUSE-CVE-001`, `BT-FUSE-CFG-001`, `BT-SIGN-001..002`, `BT-2LAYER-001`, `BT-ELECTRON-001..005`, `BT-IPC-001..003`, `BT-TAINT-EXEC/EVAL/FS/SHELL/XSS-001` |
| **AI / MCP / WebMCP** | Browser-exposed LLM SDKs (`dangerouslyAllowBrowser: true`), MCP transports (`StreamableHTTPClientTransport`, `SSEClientTransport`, `StdioClientTransport`), RFC 9728 metadata, `ai-provider` host classification, W3C WebMCP (`document.modelContext` / `navigator.modelContext`, `<form toolname=...>`) | `BT-AI-001`, `BT-AI-002`, `BT-WEBMCP-001`, `BT-WEBMCP-002` |
| **Extensions (`.vsix` / `.crx`), Lockfiles, Native Binaries & Supply Chain** | Safe CRX2/CRX3 + ZIP reader (zip-slip, symlink, ratio & streaming-size guards), lockfile integrity/provenance (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `.npmrc`, `.yarnrc.yml`), PE/Mach-O/ELF/WASM inspector + `.node`/`dlopen` tracing, `activationEvents`, lifecycle-script analyzer, AST obfuscation/encoded-loader detection, `postMessage` listener+sender, prototype pollution, Electron `loadURL`/`setWindowOpenHandler`, CSP, bidi/tag-plane/variation-selector runs, credential-path literals, egress-correlated `process.env` dumps, webhooks | `BT-BIN-001`, `BT-NATIVELOAD-001`, `BT-LOCK-001..003`, `BT-NPMRC-001..005`, `BT-EXT-001..003`, `BT-SC-SCRIPT-001..004`, `BT-SC-OBF-001..004`, `BT-POSTMSG-SEND-001`, `BT-PROTO-001`, `BT-ELECTRON-NAV-001`, `BT-SC-UNICODE-001`, `BT-SC-ENVDUMP-001`, `BT-SC-CREDREAD-001`, `BT-SC-WEBHOOK-001`, `BT-SEC-001..002` |
| **Offline Advisories, VEX Reachability & Cryptography (CBOM)** | Curated offline CVE matching + `--osv-dir` offline OSV JSON (`npm` SEMVER), conservative static VEX reachability (`OpenVEX v0.2.0` + `CycloneDX 1.7 vulnerabilities[]`), Node `crypto` / WebCrypto classification, weak primitives (`MD5`, `SHA-1`, `RC4`, `DES`, ECB, `createCipher`), PQC migration status | `BT-CVE-001`, `BT-CRYPTO-001` |
| **Passive HAR & OpenAPI Reconciliation** | Redacts auth headers, cookies, userinfo, and secret query values; aligns `Bundle ↔ HAR ↔ OpenAPI` across `{id}`/`{uuid}`/`{param}` styles; line-independent multiset diffing | `BT-HAR-001..005`, `BT-API-SHADOW-001`, `BT-API-GHOST-001` |

## Install

```bash
# Homebrew (macOS source build; Linux x86_64 prebuilt binary)
brew tap h4-labs/tap
brew install bundletrace

# Scoop (Windows x64)
scoop bucket add h4-labs https://github.com/h4-labs/scoop-bucket
scoop install h4-labs/bundletrace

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
bundletrace export report.json --format spdx --out sbom.spdx.json
bundletrace export report.json --format openvex --out vex.openvex.json
bundletrace export report.json --format openapi --out openapi.json
bundletrace export report.json --format contract --out contract.json
bundletrace export report.json --format sarif --out report.sarif
bundletrace export report.json --format html --out report.html
bundletrace export report.json --format cra --out eu-cra-readiness.md

# Gate CI on Shadow APIs, exact offline CVEs, policy configs, baseline regressions, or release-to-release surface drift
bundletrace scan ./dist --config .bundletrace.yaml --min-confidence high --ignore-rule BT-SC-UNICODE-001 --ignore-path locale-data/
bundletrace scan ./dist --baseline prev-report.json --github-summary --fail-on high
bundletrace reconcile ./dist --har capture.har --openapi openapi.yaml --fail-on high
bundletrace audit-cve ./dist --osv-dir ./osv-npm --fail-on critical
bundletrace diff before.json after.json --format html --out diff.html --fail-on high
```

### Sample `bundletrace demo` Output

```text
bundletrace 0.14.0 — offline synthetic demo (zero network, zero LLM)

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
- uses: h4-labs/bundletrace@v0.14.0
  with:
    target: "dist/"
    format: sarif
    output: bundletrace.sarif
    config: ".bundletrace.yaml"      # optional: auto-discovers .bundletrace.{yaml,yml,json}
    ignore-rules: "BT-MAP-001"       # optional: comma-separated rule IDs
    min-confidence: "high"           # optional: high | heuristic
    baseline: "baseline-report.json" # optional: fail only on new findings
    github-summary: "true"
    fail-on: high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: bundletrace.sarif
```

## Empirical Corpora (`n=113` Total Across 4 Ecosystems, 2026-12-26)

- [Interactive 7-Tab Explorer](https://h4-labs.github.io/bundletrace/) · [VSIX + Web (`n=83`)](docs/corpus-2026-12.md) · [Electron ASAR (`n=22`)](docs/electron-asar-2026-12.md) · [IPC Bridges (`464` cross-file)](docs/electron-ipc-bridges-2026-12.md) · [2-Layer Matrix (`22/22` `asar-census` × `bundletrace`)](docs/electron-2layer-matrix-2026-12.md) · [Browser Extensions (`n=8`)](docs/browser-ext-2026-12.md) · [Cross-Version Drift (`n=8`)](docs/cross_version_diff_2026-12.md) · [VSIX Bench](docs/bench_2026-12.json) · [Electron Bench](docs/bench_electron_2026-12.json)
- **Combined unified `v0.7.0` offline sweep:** **`113` real public OSS artifacts** (`68` Open VSX `.vsix` + `15` minified npm web bundles + `22` Electron `app.asar` desktop builds + `8` MV2/MV3 browser extensions) totaling **`2,992.97 MiB` (`2.92 GiB`)**, **`61,006` JS/TS files parsed** in **`18.05 s` wall-clock** (`165.9 MiB/s`, `0` crashes/panics).
- **Cross-file Electron IPC bridges (`22/22` apps, `464` bridges):** `163` paired (`renderer <-> main`), `59` orphan handlers, `242` dangling callers, **`7` payload-bearing `BT-IPC-003` signals across `4` apps** (incl. `vercel/hyper` `child_process.exec`/`execFile` plugin RPC and taint-confirmed `triliumnext/Trilium` `open-path`; `2` zero-arg constant-URL FPs cleared via `has_payload_arg`).
- **2-Layer Electron synthesis (`22/22` matched with [`asar-census`](https://github.com/h4-labs/asar-census), `2,308.54 MiB` / `48,185` JS in `8.99 s` = `256.7 MiB/s`):** `bitwarden/clients` and `gitify-app/gitify` pass binary fuses and return `0 / 0` for non-IPC-bridge critical/high inside `app.asar`; `RocketChat/Rocket.Chat.Electron@4.20.0` and `mifi/lossless-cut@v3.70.2` pass binary fuses yet set `nodeIntegration: true` / `contextIsolation: false` inside `app.asar`; `CherryHQ/cherry-studio@v2.2.12` exposes `8+` AI provider hosts, `5` `dangerouslyAllowBrowser: true` calls, and both `@modelcontextprotocol/sdk` and `@cursor/sdk` MCP transports; `9` verified offline CVEs surfaced **`16` version-range matches across `7/22` Electron apps** and **`7` across `5/68` Open VSX extensions**.
- **Official upstream schema validation (`0` errors across all 4 specs):** CycloneDX 1.7 (`bom-1.7.schema.json`, `0` dup `bom-ref`s across `5` real artifacts), SPDX 2.3 (`spdx-schema.json`, `0` dup `SPDXID`s), SARIF 2.1.0 (`sarif-2.1.0.json`, incl. `BT-IPC-003` `relatedLocations`), and OpenAPI 3.1.0 (`2022-10-07`).
- **Open VSX + Web (`n=83`, `657.32 MiB`, `10,954` JS in `8.72 s`):** `174` native binaries (`12` unsigned PE/Mach-O, including byte-identical `crypt32-ia32.node` / `crypt32-x64.node` shared by `continue.continue@2.1.0` and `amazonwebservices.amazon-q-vscode@2.13.0`), `7` exact offline CVE matches across `5/68` `.vsix` (`lodash`/`axios`), and chunk-hash-normalized diffing cutting `7/8` consecutive Open VSX release pairs to `+0 / -0`.
- **Browser extensions (`n=8`, `27.11 MiB`, `1,867` JS in `0.33 s`) & fuzzing:** `6/8` returned `0 / 0`; `70,000+` `proptest` executions (`0` panics).

## Workspace Layout

- `crates/bt-core` — canonical report schema, limits, secret redaction, host classification (`ai-provider`, `mcp`, etc.), structured stderr logger
- `crates/bt-ingest` — bounded ASAR, CRX2/CRX3/ZIP, PE/Mach-O/ELF/WASM binary inspector, sourcemap, `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, and browser `manifest.json` parsers
- `crates/bt-js` — `oxc_parser`/`oxc_ast_visit` (`=0.164.0`) analyzer, closure-aware taint tracking, bundler/inlined-dep fingerprinting, AI/MCP surface checks, exact offline CVE advisories, WebMCP/RSC/IPC/CBOM/Unicode checks
- `crates/bt-har` — passive HAR parser with secret scrubbing and OpenAPI 3.0/3.1 JSON/YAML loader
- `crates/bt-diff` — `Bundle <-> HAR <-> OpenAPI` reconciliation and line-independent multiset release diff
- `crates/bt-emit` — CycloneDX 1.7, OpenAPI 3.1, CLI/MCP contract, SARIF 2.1.0, Markdown, and zero-CDN HTML (scan + diff) emitters
- `crates/bundletrace` — CLI binary (`scan`, `reconcile`, `diff`, `export`, `audit-cve`, `demo`, `version`)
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
- **Native signature checks are structural, not trust-verified:** `BT-BIN-001` checks whether PE (`WIN_CERTIFICATE`) or Mach-O (`LC_CODE_SIGNATURE`) signature headers are present and non-empty; it does not validate certificate chains, notarization, or CRL/OCSP revocation offline.
- **Offline CVE table scope:** `audit-cve` checks a small curated set of verified high-impact package ranges (`CVE-2025-55182`, `CVE-2025-66478`, `CVE-2021-23337`, `CVE-2024-39338`) without network access; it does not replace a full OSV/NVD database feed.
- **WebMCP draft status:** `document.modelContext` / `navigator.modelContext` and declarative `<form toolname=...>` reflect the W3C Community Group draft and may evolve.

## Verify Locally

```bash
export CARGO_TARGET_DIR=/tmp/bundletrace-target
cargo test --workspace
cargo build --release --bin bundletrace
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
