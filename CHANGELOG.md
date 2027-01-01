# Changelog

## [0.19.0] - 2027-01-01

### Added
- **MCP `2026-07-28` `_meta` & SEP-2549 response-cache checks (`bt-js::ai_surface`):**
  - Added `io.modelcontextprotocol/protocolVersion` (`mcp-2026-meta`) and `io.modelcontextprotocol/clientCapabilities` (`mcp-2026-caps`) markers to `BT-AI-001`.
  - Added `BT-MCP-CACHE-001` (`High`, `CWE-524`) detecting `cacheScope: "public"` within 5 lines of credential/env secret references (`authorization`, `bearer`, `api_key`, `process.env`, `secret`, `password`, `credential`, `cookie`).
  - Added `BT-MCP-TTL-001` (`Medium`, `CWE-613`) detecting negative `ttlMs` literals or `ttlMs > 86,400,000` (24h), matching `agenttap v0.17.0`.

### Changed
- Bumped workspace crates, `action.yml`, `npm/package.json`, and `README.md` to `0.19.0`.

## [0.18.0] - 2027-01-01

### Added
- **SARIF 2.1.0 & JUnit XML for `bundletrace diff` (`bt-emit::diff_ci`, CLI `--format sarif|junit`):** emits OASIS SARIF `2.1.0` with SHA-256 `primaryLocationLineHash` fingerprints (`baselineState: "new"`, omitting resolved findings from open results) and strict XML-escaped JUnit XML across findings, auth scheme downgrades, IPC regressions, WebMCP schema drift, added permissions, and crypto regressions.

### Changed
- `diff_svg` footer now reads `bt_core::TOOL_VERSION` instead of a hardcoded version string.
- Bumped workspace crates, `action.yml`, and `npm/package.json` to `0.18.0`.

## [0.17.0] - 2027-01-01

### Added
- **Unified `bundletrace-diff/v1` proof contract (`bt-diff`):** `DiffReport` now emits `schema: "bundletrace-diff/v1"`, deterministic `verdict` (`clear|unchanged|remediated|improved|regressed|mixed`), bounded `regression_score` (`0..1000`), `introduced_count`, and `fixed_count` (`#[serde(default)]` for backwards-compatible snapshot loading).
- **Standalone zero-script Delta SVG (`bt-emit::diff_svg`, CLI `--format svg`):** renders auth scheme downgrades, IPC regressions, WebMCP schema drift, crypto regressions, added permissions, and finding deltas as an XSS-escaped SVG with `data-verdict`.
- **`emit_diff_markdown` verdict header** showing verdict, regression score, introduced, and fixed counts.

### Changed
- Bumped workspace crates, `action.yml`, `npm/package.json`, and `README.md` to `0.17.0`.

## [0.16.0] - 2026-12-31

### Added
- Five verified offline JS/Electron/npm advisories in `bt-js` (`CVE-2025-29927` Next.js middleware auth bypass, `CVE-2025-30208` Vite `@fs` arbitrary file read, `CVE-2025-7783` `form-data` predictable `Math.random()` multipart boundary, `CVE-2025-5889` `brace-expansion` ReDoS, and `CVE-2025-58754` `axios` unbounded `data:` URI DoS) with boundary tests covering vulnerable and patched versions.

### Changed
- Bumped workspace crates, `action.yml`, `npm/package.json`, and `README.md` to `0.16.0`.

## [0.15.0] - 2026-12-31

- **Modern Platform & AI Token Redaction (`bt-core::redact`):**
  - Added Cloudflare (`cfat_`/`cfut_`), Supabase (`sbp_`/`sb_secret_`), Vercel (`vcp_`), Notion (`ntn_`), Replicate (`r8_`), Pinecone (`pcsk_`), Tavily (`tvly-`), and Grafana (`glsa_`) token patterns to `SECRET_SPECS` (matching `agenttap v0.12.0` / `agentir v0.11.0`), and added `client_assertion` and `x-amz-credential` to `is_secret_key`.
- **MCP 2026-07-28 & AI Provider Surface Expansion (`bt-js::ai_surface`):**
  - Added `/.well-known/oauth-authorization-server` (`oauth-rfc8414`), `client-metadata.json` (`mcp-oauth-cimd`), and `MCP-Protocol-Version` (`mcp-protocol-header`) markers to `scan_ai_and_mcp_surface`.
  - Added `api.tavily.com`, `api.replicate.com`, `api.pinecone.io`, `api.cerebras.ai`, `api.sambanova.ai`, `api.together.ai`, `inference.huggingface.co`, `router.huggingface.co`, `api.voyageai.com`, and `api.elevenlabs.io` to `is_ai_provider_host`.
- **AI Coding Agent Lifecycle Targeting (`bt-js::supply_chain`):**
  - Expanded `BT-SC-SCRIPT-003` to detect lifecycle scripts targeting AI coding agent credential stores (`.claude/.credentials.json`, `.codex/auth.json`, `.config/goose/secrets.yaml`, `.gemini/`, `.cursor/mcp.json`, `.copilot/mcp-config.json`, `anthropic_api_key`, `openai_api_key`).
  - Expanded `BT-SC-SCRIPT-004` to detect persistence writes into AI coding agent hooks and MCP configs (`.claude/hooks`, `.cursor/hooks`, `.trae/hooks`, `.mcp.json`).

## [0.14.1] - 2026-12-29

- **Release Pipeline Resilience (`.github/workflows/release.yml`):**
  - Decoupled `build-macos` (`aarch64-apple-darwin`) into a non-blocking post-publish job (`needs: [publish]`, `continue-on-error: true`, `timeout-minutes: 25`) that attaches the macOS tarball and updates `SHA256SUMS.txt` when GitHub's macOS ARM64 runner pool is available, preventing runner capacity outages from blocking Linux and Windows releases.

## [0.14.0] - 2026-12-29

- **Windows Release Archive Layout & npm Launcher Hardening (`.github/workflows/release.yml`, `npm/cli.js`):**
  - Staged Windows release zip contents flat at archive root (fixing `target/x86_64-pc-windows-msvc/release/bundletrace.exe` nesting present in `v0.13.0` archives) and added archive-layout verification for both `.zip` and `.tar.gz` artifacts.
  - Added legacy nested-path promotion (`resolveExtractedBinary`) and post-extraction existence checks in `npm/cli.js`, plus HTTP request timeouts, partial-download cleanup, `SHA256SUMS.txt` cleanup in `finally`, and offline tests in `npm/cli.test.js`.
  - First release built with `aarch64-apple-darwin` in `release.yml` alongside `x86_64-unknown-linux-gnu` and `x86_64-pc-windows-msvc`.
- **URL Redaction & Modern Secret Coverage (`bt-core::redact`):**
  - Redacted secret keys/values inside URL fragments (`#access_token=...`, raw token fragments) without altering query-key extraction.
  - Masked embedded userinfo in malformed URLs that fail `url::Url::parse` and flagged `had_userinfo = true`.
  - Extended `SECRET_SPECS` to cover OpenAI `sk-svcacct-`/`sk-admin-`, Groq `gsk_`, Perplexity `pplx-`, xAI `xai-`, PyPI `pypi-AgEI...`, DigitalOcean `dop_v1_`, Linear `lin_api_`, age `AGE-SECRET-KEY-1...`, and Databricks `dapi...` tokens.
- **Archive Zip-Bomb Guard (`bt-ingest::crx`):**
  - Added defense-in-depth post-inflate enforcement of `max_zip_compression_ratio` and `max_total_bytes` against actual inflated byte length (`buf.len()`) alongside `zip` header validation, with regression tests covering genuine high-ratio and spoofed-size entries.

## [0.13.0] - 2026-12-27

- **Lockfile Integrity, Provenance & Config Hygiene (`bt-ingest::manifest`):**
  - Preserved `integrity`, `resolved`, and `hasInstallScript` across `package-lock.json`, `pnpm-lock.yaml` (v6/v9), and `yarn.lock` (classic v1 + berry YAML); emits `BT-LOCK-001` (missing or SHA-1 weak integrity), `BT-LOCK-002` (plaintext HTTP/Git, unpinned non-SHA-40 Git refs, mutable `*`/`latest` specs, non-standard external tarballs), and `BT-LOCK-003` (mixed-registry drift / dependency-confusion risk).
  - Expanded `package.json` lifecycle hook coverage (`preinstall`, `install`, `postinstall`, `prepare`, `preuninstall`, `postuninstall`, `prepack`, `prepublishOnly`).
  - Added `.npmrc` and `.yarnrc.yml` supply-chain auditors (`BT-NPMRC-001..005`: HTTP registry / `unsafeHttpWhitelist`, `strict-ssl=false`, redacted hardcoded `_authToken`/`npmAuthToken`, `ignore-scripts`/`enableScripts`, and release-cooldown `min-release-age`/`npmMinimalAgeGate`).
- **Behavioral Supply-Chain & AST Rules (`bt-js::supply_chain`, `bt-js::analyzer`):**
  - Added `analyze_lifecycle_script` (`BT-SC-SCRIPT-001..004`: download-and-execute pipes, encoded PowerShell, inline `node -e` loaders, credential/token/publish/workflow references, temp droppers, and persistence hooks).
  - Added high-precision obfuscation and loader checks (`BT-SC-OBF-001` `_0x` string-array rotation, `BT-SC-OBF-002` AST `eval`/`new Function`/`vm.runIn*` on `atob`/`Buffer.from(..., 'base64'|'hex')`, `BT-SC-OBF-003` dynamic/reflective `child_process`/`dlopen` lookups, `BT-SC-OBF-004` inline `WebAssembly.instantiate` byte arrays).
  - Correlated `BT-SC-ENVDUMP-001` with outbound HTTP/WS/webhook egress in the same module (downgrading isolated reads to `Low`/`Info` and escalating co-occurring egress to `High`/`Medium`).
  - Added `BT-POSTMSG-SEND-001` (`postMessage(nonLiteral, '*')`), `BT-PROTO-001` (tainted computed property writes lacking `__proto__`/`constructor`/`prototype` guards), `BT-ELECTRON-NAV-001` (tainted `loadURL` and unvalidated `setWindowOpenHandler`), and `BT-NATIVELOAD-001` (`require('*.node')` / `process.dlopen`, escalated to `High` alongside unsigned native binaries).
- **OpenVEX v0.2.0, CycloneDX 1.7 VEX & Offline OSV (`bt-emit::openvex`, `bt-js::advisories`):**
  - Added `--format openvex` (`@context: https://openvex.dev/ns/v0.2.0`) and populated CycloneDX 1.7 `vulnerabilities[]` with `analysis.state`, `analysis.justification`, and `affects[].ref` mapped to emitted `bom-ref`s, plus SARIF `vexStatus` properties and EU CRA VEX counts.
  - Added conservative static reachability classification (`affected` / `not_affected` / `under_investigation`) backed by AST `reachability_hints` (`lodash.template`, RSC `server_actions`, `electron_binary` `RunAsNode` fuse state for `CVE-2026-70597`).
  - Added `--osv-dir <path>` on `scan` and `audit-cve` for 100% offline OSV JSON (`npm` SEMVER) matching, and expanded curated advisories to cover `braces` (`CVE-2024-4068`), `tar` (`CVE-2024-28863`), `express` (`CVE-2024-43796`), and `send` (`CVE-2024-43799`).
  - Extended `scripts/validate_schemas.py` with `--openvex` structural validation.

## [0.10.0] - 2026-12-26

- **Policy Config & Filtering Controls (`.bundletrace.yaml` / `--config`, `--ignore-rule`, `--ignore-path`, `--min-confidence`):**
  - Added YAML/JSON `ScanConfig` loaded via `--config <path>` or auto-discovered from `.bundletrace.yaml`, `.bundletrace.yml`, or `.bundletrace.json` in the working directory (zero new external dependencies).
  - Added repeatable `--ignore-rule <ID>` (case-insensitive) and `--ignore-path <substr>`, plus `--min-confidence high|heuristic` (implemented `FromStr` and `Confidence::meets` in `bt-core`), applied before `--baseline`, `--github-summary`, output rendering, and effective `--fail-on`.
  - Wired `config`, `ignore-rules`, and `min-confidence` inputs in `action.yml` (default `v0.10.0`).
- **Workspace Packaging Metadata:** added `version = "0.10.0"` on internal workspace deps and inherited `repository`/`homepage` across all 7 crates for clean `cargo package` / `crates.io` readiness.

## [0.9.0] - 2026-12-26

- **CI Baseline Suppression (`--baseline <report.json>`):** suppresses unchanged finding fingerprints from an existing `bundletrace` JSON report, records suppression count in `stats.warnings`, and gates `--fail-on` strictly on newly introduced findings so teams can adopt CI gating immediately without legacy backlog churn.
- **GitHub Actions Step Summary (`--github-summary`):** appends a concise Markdown summary table (target, artifact kind, Electron binary grade/signing state, severity breakdown, and top 25 findings) directly to `$GITHUB_STEP_SUMMARY`.
- **Action Runner Resilience (`action.yml`):** wired optional `baseline` and `github-summary` inputs, bumped default tag to `v0.9.0`, and switched `darwin` runners to build cleanly from `${GITHUB_ACTION_PATH}/Cargo.toml` (avoiding 404 on macOS runners while Linux prebuilt releases stay checksum-verified).
- **Real-world verification:** verified Layer-1+Layer-2 scanning against a real local unpacked Windows Electron desktop installation (`electron_binary.fuses.found == true`, `signing.format == "pe"`).

## [0.8.0] - 2026-12-26

- **Unified 2-Layer Electron Binary + `app.asar` Engine (`bt-ingest::electron_bin`, zero new dependencies):**
  - Streaming 4 MiB chunked Electron Fuse v1 scanner (128-byte overlap, handles 200+ MiB binaries with constant RAM), universal Mach-O slice counting, `Electron/X.Y.Z` version extraction, `CVE-2026-70597` check (`< 39.8.8`, `< 40.9.0`, `< 41.2.1`), and hardening grade (`A+`/`A`/`B`/`C`/`D`/`F`).
  - Seek-based offline Windows PE32/PE32+ `IMAGE_DIRECTORY_ENTRY_SECURITY` (`WIN_CERTIFICATE` PKCS#7 count) and macOS thin/Fat64 Mach-O `LC_CODE_SIGNATURE` inspection (SuperBlob, CodeDirectory `CS_ADHOC`/`CS_RUNTIME`, Team ID, Signing ID, and 5 injection entitlements).
  - Auto-discovers host Electron binaries when scanning Electron app directories (prioritizing `Electron Framework` + main executable on macOS, or largest `.exe`/ELF next to `resources/app.asar`) and supports direct single-binary scanning.
  - Emits deterministic Layer-1 & 2-layer rules: `BT-FUSE-001..007`, `BT-FUSE-CVE-001`, `BT-SIGN-001..002`, and **`BT-2LAYER-001`** (CRITICAL, distinguishing dual-layer exposure vs binary-hardened bypass).
  - Rendered cleanly in Markdown (`## Electron Binary Audit (Layer 1)`) and zero-CDN HTML reports without breaking any official upstream schema (`0` errors across CycloneDX 1.7, SPDX 2.3, SARIF 2.1.0, OpenAPI 3.1).
  - Added `20,000` `proptest` fuzz cases across `scan_electron_fuses_bytes` and `inspect_binary_signing_bytes` plus `end_to_end_unified_2layer_electron_dir_scan` CLI E2E test.
- **macOS Release CI:** switched `build-macos` runner from `macos-15` to `macos-14` for both `aarch64-apple-darwin` and `x86_64-apple-darwin`.

## [0.7.0] - 2026-12-26

- **Cross-file Electron IPC bridge pairing (`bt-js::ipc_graph`, `BT-IPC-003`):** pairs renderer/preload callers (`ipcRenderer.invoke`/`send`/`sendSync`) with main-process handlers (`ipcMain.handle`/`on`) across all modules in an `app.asar`, cross-links intra-procedural `BT-TAINT-*` chains seeded from `ipc:<channel>(...)`, and gates `BT-IPC-003` on payload-bearing handlers (`callback_param_count >= 2`, counting destructured params) or taint confirmation (clearing zero-argument hardcoded URL hits in `electron/fiddle` and `ytmdesktop`).
- **SARIF 2.1.0 `relatedLocations` + HTML/Markdown bridge tables:** `BT-IPC-003` findings now attach SARIF `relatedLocations` pointing from `main` handlers directly to matched renderer/preload callers (validated `0` errors vs `sarif-schema-2.1.0.json`).
- **Unified `v0.7.0` 113-artifact sweep (`18.05 s` total = `165.9 MiB/s`, `0` crashes):** re-scanned all `68` `.vsix` + `15` web bundles (`8.72 s`), `22` Electron `app.asar` (`8.99 s`, `256.7 MiB/s`, `464` bridges / `163` paired / `7` `BT-IPC-003`), and `8` browser extensions (`0.33 s`). Added `scripts/bench_electron.py` (`CherryHQ/cherry-studio` `232.9 MiB`: `547.5 ms` vs `1,057.6 ms` Python ASAR+regex = `1.93×`; `usebruno/bruno` `234.3 MiB`: `474.8 ms` vs `652.3 ms` = `1.37×`; `RocketChat` `103.4 MiB`: `296.8 ms` vs `319.3 ms` = `1.08×`). Added `IPC Bridges` tab (7th tab) and Electron benchmark table to `docs/site`.

## [0.6.0] - 2026-12-26

- **4.5× real-world speedup with zero semantic drift (`bt-core`, `bt-js`):** added `O(log L)` `LineIndex` (`offset -> (line, col)`), single-pass `RegexSet` secret prefilter in `detect_secret`, `str::is_ascii()` fast-path in `scan_hidden_unicode`, and removed the unused `oxc_semantic` pass. Verified exact full-JSON equality across `saoudrizwan.claude-dev` (`3,770.4 ms -> 834.6 ms` 5-run median, `4.5×`), `rooveterinaryinc.roo-cline` (`2,319.2 ms -> 711.5 ms`), `eamodio.gitlens` (`305.5 ms -> 190.0 ms`, faster than naive Python byte-regex `191.8 ms`), `ms-python.python` (`148.3 ms -> 120.8 ms`), and `ritwickdey.liveserver` (`135.3 ms -> 120.9 ms`). The 22-app Electron `app.asar` sweep dropped from `11.12 s` (`207.6 MiB/s`) to **`8.71 s` (`264.9 MiB/s`)**.
- **9 verified offline CVEs with exact per-CVE CWEs (`bt-js::advisories`):** replaced hardcoded `CWE-502` with accurate CWE mappings (`CWE-502`, `CWE-94`, `CWE-918`, `CWE-1333`, `CWE-400`) and added `CVE-2025-27152` (`axios < 0.30.0` / `1.0.0..1.8.1`), `CVE-2024-21538` (`cross-spawn`), `CVE-2024-37890` (`ws`), `CVE-2024-45296` (`path-to-regexp`), and `CVE-2024-45590` (`body-parser`). Surfaced **`16` version-range matches across `7/22` Electron apps** and **`7` across `5/68` Open VSX extensions** (incl. `axios@1.7.4` in `hashicorp.terraform` and `axios@0.21.0` in `tabnine.tabnine-vscode`; reachability triage still required).
- **CI & packaging verification:** added official 4-schema CI validation (`scripts/validate_schemas.py` with cache & retry across `CycloneDX 1.7`, `SPDX 2.3`, `SARIF 2.1.0`, `OpenAPI 3.1.0`), `node --test npm/cli.test.js` offline launcher/checksum tests, explicit `Regulation (EU) 2024/2847` citation in `--format cra` header, and fixed `Electron ASAR` tag-column wrapping on `docs/site`.

## [0.5.0] - 2026-12-26

- **SPDX 2.3 JSON SBOM export (`--format spdx`, `bt-emit::spdx`):** validated with `0` errors and `0` duplicate `SPDXID`s against the official `spdx-schema.json` (v2.3) across `sample`, `RocketChat` (`437` pkgs), and `bitwarden` (`43` pkgs); shares SPDX license list with `cyclonedx.rs`. All 4 major enterprise schemas (`CycloneDX 1.7`, `SPDX 2.3`, `SARIF 2.1.0`, `OpenAPI 3.1.0`) pass official validation with `0` errors.
- **Expanded 22-app Electron `app.asar` corpus (`n=113` total across 4 ecosystems):** added streaming `.deb` (`dpkg-deb --fsys-tarfile`), `.tar.bz2`/`.tar.xz`, and `.AppImage` (`7z`) extraction, expanding coverage to `usebruno/bruno`, `CherryHQ/cherry-studio`, `ferdium/ferdium-app`, `logseq/logseq`, `laurent22/joplin`, `mifi/lossless-cut`, `standardnotes/app`, `marktext/marktext`, `vercel/hyper`, `ytmdesktop/ytmdesktop`, and `upscayl/upscayl` (`2,308.54 MiB`, `48,185` JS in `11.12 s` = `207.6 MiB/s`, `22/22` matched with `asar-census`).
- **Unicode precision fixes (`bt-js::unicode`):** exempted standard RGI subdivision flag emoji sequences (`U+1F3F4 … U+E007F`), clearing tag-plane FPs in `logseq` (`2 -> 0`), `marktext` (`1 -> 0`), `AFFiNE` (`2 -> 1`), and `lossless-cut` (`5 -> 3` highs); downgraded `bidi-override` inside CLDR `/locale-data/` and `intl-displaynames` paths to `LOW`/`heuristic` (`ferdium` `17 -> 5` highs).

## [0.4.0] - 2026-12-26

- **Official upstream schema compliance (`0` errors across all 3 specs):**
  - Fixed CycloneDX 1.7 (`bom-1.7.schema.json`) validation bugs caught against real artifacts (`sample`, `RocketChat`, `bitwarden`, `trilium`, `claude-dev`): renamed `classicSecurityLevel` -> `classicalSecurityLevel`, routed compound SPDX expressions (`(MPL-2.0 OR Apache-2.0)`, etc.) to `expression` and non-SPDX names to `license.name`, and guaranteed unique `bom-ref`s across components, crypto assets, and services (`0` errors, `0` duplicate `bom-ref`s).
  - Verified `SARIF 2.1.0` (`sarif-2.1.0.json`: `0` errors) and `OpenAPI 3.1.0` (`2022-10-07`: `0` errors).
- **Lockfile parsers (`bt-ingest::manifest`):** added bounded `pnpm-lock.yaml` (v6/v9) and `yarn.lock` (classic v1 + berry YAML) dependency recovery (max `5,000` packages each).
- **Chunk-hash-normalized diffing (`bt-diff::diff`):** collapsed rebuilt 8–16 char alphanumeric content-hash filename segments containing at least one digit (`Main-D7GNXQIT.js` -> `Main-<hash>.js`), eliminating remaining phantom churn on `saoudrizwan.claude-dev` (`+3/-3` -> `+0/-0`) and `cweijan.vscode-database-client2` (`+2/-2` -> `+0/-0`) while keeping genuine deltas (`rooveterinaryinc.roo-cline`: `+Object.keys(process.env)`, `-SHA-1`).
- **Interactive explorer & `casegraph` integration:** added `2-Layer Matrix` (`asar-census` x `bundletrace`, `11/11`) and `Browser Ext` (`n=8` MV2/MV3) tabs to `docs/site/index.html`; paired with native `bundletrace-json` adapter in `h4-labs/casegraph`.

## [0.3.0] - 2026-12-25

- **EU CRA technical readiness export (`--format cra`):** emits a sober Annex I, Part I / Part II (1) engineering evidence Markdown snapshot (SBOM coverage, offline CVE matches, CBOM weak/PQC assets, native binary signature headers, AI/MCP egress, explicit non-certification disclaimer).
- **Real Electron `app.asar` corpus (`n=11`, `630.99 MiB`, `13,968` JS in `3.86 s` = `163.3 MiB/s`):** scanned official releases of `bitwarden/clients`, `triliumnext/Trilium`, `mattermost/desktop`, `RocketChat/Rocket.Chat.Electron`, `toeverything/AFFiNE`, `jgraph/drawio-desktop`, `Eugeny/tabby`, `sindresorhus/caprine`, `gitify-app/gitify`, `SpacingBat3/WebCord`, and `electron/fiddle` (combined `94` artifacts, `1.26 GiB`, `24,922` JS files, `0` crashes).
- **False-positive fixes from Electron dogfooding:**
  - `bt-core::redact`: tightened bare `sk-` OpenAI/Anthropic key regex to `>= 40` alphanumeric chars (`>= 32` after `sk-proj-`/`sk-ant-`), eliminating `sk-SK-*` locale-chunk false positives on `triliumnext/Trilium`.
  - `bt-js::analyzer`: narrowed `createCipher` to `*.crypto.createCipher` or 2-arg `createCipher("<alg>", pw)`, eliminating 3-arg local helper false positives on `bitwarden/clients` (`0` critical / `0` high).
- **Unix CLI hygiene & fuzz verification:** handled `ErrorKind::BrokenPipe` gracefully on stdout (`bundletrace demo | head` exits `0` without panicking); completed `50,000` `proptest` fuzz executions (`10,000` per target across `asar`, `crx`/ZIP, `native`, `har`, and `oxc` JS analyzer) with `0` panics.
- **Distribution:** synced `h4-labs/homebrew-tap` (Linux x86_64) and `h4-labs/scoop-bucket` (Windows x64) with published `v0.2.0` checksums; updated `build_corpus_site.py` with the `Electron ASAR` tab.

## [0.2.0] - 2026-12-25

- **Closure-aware intra-procedural taint:** preserves outer taint into nested closures while respecting parameter shadowing, clean re-declarations, and common sanitizer calls (`sanitize`, `escapeHtml`, `encodeURIComponent`, `basename`, `parseInt`, `Number`, `Boolean`).
- **Native binary & WASM inspection (`bt-ingest::native`):** inspects `.node`, `.wasm`, `.dll`, `.exe`, `.dylib`, and `.so` headers (ELF, PE/`WIN_CERTIFICATE`, Mach-O/fat/`LC_CODE_SIGNATURE`, WASM) with SHA-256 digests and `BT-BIN-001` unsigned PE/Mach-O reporting.
- **Bundler & inlined dependency fingerprinting (`bt-js::bundler`):** identifies `webpack`, `turbopack`, `vite`, `esbuild`, `parcel`, and `rolldown` plus 20 structural dependency markers.
- **AI / MCP surface & exact offline CVEs (`bt-js::ai_surface`, `bt-js::advisories`):** flags `dangerouslyAllowBrowser: true` (`BT-AI-002`), MCP transports and RFC 9728 metadata (`BT-AI-001`), classifies `ai-provider` hosts, and adds `audit-cve` (`CVE-2025-55182`, `CVE-2025-66478`, `CVE-2021-23337`, `CVE-2024-39338`).
- **Diff accuracy & HTML output:** switched `diff_reports` from line-sensitive fingerprint matching to line-independent multiset matching `(rule_id, file, normalized_snippet)`, cutting phantom churn on `rooveterinaryinc.roo-cline 3.53.0 -> 3.54.0` from `+49 / -49` to `+1 / -1`. Added `diff --format html` zero-CDN interactive report and full binary E2E CLI tests (`cli_e2e.rs`).
- **Expanded empirical corpus (`n=83`), cross-version drift & benchmarks:** `68` Open VSX `.vsix` + `15` npm web bundles (`657.32 MiB`, `10,954` JS files, `20.33 s`, `174` native binaries, `12` unsigned PE/Mach-O, `0` crashes); 8 consecutive Open VSX release diffs; 5-run median benchmark vs naive 2-regex Python baseline.
- **Release workflow resilience:** required `build-core` (`ubuntu-latest` + `windows-latest`), optional `build-macos` (`macos-15`, `continue-on-error: true`, `timeout-minutes: 25`), ensuring macOS queue starvation never blocks Linux/Windows release artifacts or SLSA attestations.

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
