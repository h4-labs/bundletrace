# Public OSS Electron `app.asar` Corpus (`2026-12-26`, `n=22`)

Offline read-only scan executed with `bundletrace 0.7.0 --release` (`oxc-0.164.0`, initial sweep `v0.5.0`, zero binary execution, zero network calls during scanning) across `resources/app.asar` extracted from **22 official public OSS Electron release archives** (`.zip`, `.tar.gz`, `.tar.bz2`, `.deb` via `dpkg-deb --fsys-tarfile`, and `.AppImage` via `7z`). One target (`minbrowser/min@v1.35.8`) did not ship a standalone `resources/app.asar` in the selected `.deb`.

- **Data files:** [`electron_asar_corpus_2026-12.json`](electron_asar_corpus_2026-12.json) · [`electron-2layer-matrix-2026-12.md`](electron-2layer-matrix-2026-12.md) · [Interactive Explorer](https://h4-labs.github.io/bundletrace/)
- **Reproduce:**
  ```bash
  python3 scripts/run_electron_corpus.py \
    --bin target/release/bundletrace \
    --cache-dir /tmp/bt-corpus/electron \
    --out-json docs/electron_asar_corpus_2026-12.json
  python3 scripts/cross_audit_electron.py
  ```

## Aggregate Metrics (`v0.7.0` Engine + Cross-File IPC Bridges + 9 Verified CVEs)

| Metric | Value |
|---|---:|
| Electron `app.asar` archives scanned | `22` (`1` skipped) |
| Total `app.asar` bytes | `2,308.54 MiB` (`2.25 GiB`) |
| JS/TS files parsed | `48,185` |
| Sum of per-artifact wall-clock scan time | `8,994.57 ms` (`8.99 s`, `256.7 MiB/s`) |
| Cross-file IPC bridges (`paired / orphan / dangling`) | `464` (`163 / 59 / 242`; `7` `BT-IPC-003`) |
| Exact offline CVE matches (`BT-CVE-001`, 9 CVEs) | `16` across `7` apps |
| IPC channels extracted (`ipcMain` / `ipcRenderer` / `contextBridge`) | `837` |
| External hosts (`services`) / endpoints | `722` / `89` |
| Native / WASM binaries inside `app.asar` (`unsigned PE/Mach-O`) | `33` (`7`) |
| Cryptographic assets (`weak`) | `285` (`81`) |
| Matched with `asar-census` Fuse v1 scorecard | `22 / 22` |
| Crashes / panics | `0` |

## Per-App Summary (`22 / 22` Matched With `asar-census`)

See [`electron-2layer-matrix-2026-12.md`](electron-2layer-matrix-2026-12.md) for the full joined Fuse v1 + `app.asar` table (`RunAsNode`, `AsarInt`, `OnlyAsar`, IPC, hosts, native bins, sourcemaps, and `Crit / High`).

## Real-World Precision Fixes Driven by This Corpus

1. **RGI subdivision flag emoji exemption (`bt-js::unicode`, `v0.5.0`):** `U+1F3F4 … U+E007F` flag tag sequences (e.g., England/Scotland/Wales emoji) previously triggered `BT-SC-UNICODE-001` (`tag-plane-smuggling U+E0067`) inside `logseq`, `marktext`, `AFFiNE`, and bundled `zod` tests. Exempting valid flag sequences cleared `logseq` (`2 -> 0`), `marktext` (`1 -> 0`), `AFFiNE` (`2 -> 1`), and `lossless-cut` (`5 -> 3` highs) while keeping tag-plane smuggling outside flag sequences `HIGH`.
2. **CLDR / `intl-displaynames` locale-data awareness (`bt-js::unicode`, `v0.5.0`):** downgraded `bidi-override` inside `/locale-data/` and `intl-displaynames` paths to `LOW`/`heuristic` (`ferdium/ferdium-app` `17 -> 5` highs) without hiding them.
3. **Prior `v0.3.0` fixes preserved:** `sk-SK` locale chunk FP (`triliumnext/Trilium`) and 3-arg local `createCipher(key, bits, bool)` helper FP (`bitwarden/clients`: `0` critical / `0` high).

## Notable Verified Observations (Not Claimed as Exploits)

- **AI Desktop & API Clients:**
  - `CherryHQ/cherry-studio@v2.2.12` (`232.9 MiB`, `4,867` JS in `638 ms`): references `8+` AI provider hosts (`api.anthropic.com`, `api.openai.com`, `api.deepseek.com`, `api.fireworks.ai`, `api.groq.com`, `api.mistral.ai`, `api.x.ai`, `generativelanguage.googleapis.com`), `5` `dangerouslyAllowBrowser: true` calls (`BT-AI-002`), and both `@modelcontextprotocol/sdk` and `@cursor/sdk` MCP transports (`StreamableHTTP`, `SSE`, `Stdio`, `/.well-known/oauth-protected-resource`); binary fuses remain unhardened (`RunAsNode=ENABLED`, `AsarInt=DISABLED`, `OnlyAsar=DISABLED`).
  - `usebruno/bruno@v4.4.0` (`234.3 MiB`, `491 ms` = `477 MiB/s`): `0` critical / `0` high, ships `1,240` sourcemaps, references `api.anthropic.com` and `api.openai.com`, and keeps `RunAsNode=ENABLED` / `AsarInt=DISABLED`.
  - `logseq/logseq@2.0.4` (`182.2 MiB`): `0` critical / `0` high, bundles `@modelcontextprotocol/sdk` transports (`StreamableHTTP`, `SSE`, `Stdio`, `/.well-known/oauth-protected-resource`).
- **2-Layer Contrast (Binary Fuses vs Inside `app.asar`):**
  - `bitwarden/clients@desktop-v2026.11.2` and `gitify-app/gitify@v8.4.0` pass binary fuses (`RunAsNode=OFF`, `AsarInt=ON`, `OnlyAsar=ON`) and return `0` critical / `0` high for non-IPC-bridge checks inside `app.asar` (Bitwarden has `1` heuristic `BT-IPC-003` hit on `launchUri`, which delegates to `this.shell.openExternal(uri, safe_urls_1.UrlType.CipherUri)`; see [`electron-ipc-bridges-2026-12.md`](electron-ipc-bridges-2026-12.md)).
  - `RocketChat/Rocket.Chat.Electron@4.20.0` passes the same binary fuses yet ships `519` sourcemaps, 6 `BrowserWindow` constructors with `nodeIntegration: true` / `contextIsolation: false` (`app/main.js`), `axios@1.6.0` (`CVE-2024-39338`, `CVE-2025-27152`), and `lodash@4.17.15` (`CVE-2021-23337`).
  - `mifi/lossless-cut@v3.70.2` passes binary fuses (`RunAsNode=OFF`, `AsarInt=ON`, `OnlyAsar=ON`) yet sets `nodeIntegration: true` / `contextIsolation: false` (`out/main/index.js:2412`), ships `3` unsigned `@electron-internal/extract-zip` `.node` addons, and accidentally bundles `zod/src/*/tests/string.test.ts` test fixtures (containing synthetic JWT test strings — not leaked production credentials).
- **Unsigned Native Addons Inside `app.asar` (`7` total):** `vercel/hyper@v3.4.1` (`4`: `fsevents.node` + 3 `native-reg` win32 `.node` addons) and `mifi/lossless-cut@v3.70.2` (`3`: `@electron-internal/extract-zip` macOS/Windows `.node` addons).
- **Expanded Offline CVE Hits (`16` across `7` of `22` Electron apps, 9 verified CVEs):** `vercel/hyper@v3.4.1` (`4` `cross-spawn` `CVE-2024-21538`), `RocketChat/Rocket.Chat.Electron@4.20.0` (`axios` `CVE-2024-39338` + `CVE-2025-27152`, `lodash` `CVE-2021-23337`), `ferdium/ferdium-app@v7.2.3` (`2` `lodash` `CVE-2021-23337`, `path-to-regexp@2.4.0` `CVE-2024-45296`), `sindresorhus/caprine@v2.61.0` (`2` `cross-spawn` `CVE-2024-21538`, `lodash@4.17.10` `CVE-2021-23337`), `SpacingBat3/WebCord@v5.0.3` (`ws@8.8.1` `CVE-2024-37890`), `logseq/logseq@2.0.4` (`cross-spawn@6.0.0` `CVE-2024-21538`), and `Eugeny/tabby@v1.0.238` (`cross-spawn@7.0.3` `CVE-2024-21538`). Note: `CVE-2024-21538` / `CVE-2024-45296` / `CVE-2024-37890` reflect version-range matches in `package.json` and require reachability triage before claiming exploitability.
- **Redacted Signals Requiring Manual Context:** `ferdium/ferdium-app@v7.2.3` contains a hardcoded 248-char JWT literal in `internal-server/app/Controllers/Http/UserController.js:1` (value redacted, never decoded/disclosed — may be a local/dummy server token); `standardnotes/app` embeds `MD5` ×2 and 3 bidi controls in markdown editors; `laurent22/joplin@v3.7.27` embeds `MD5` ×11 (`main.bundle.js`, `main-html.bundle.js`, `prebuild-install`).
