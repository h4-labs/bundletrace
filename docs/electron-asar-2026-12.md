# Public OSS Electron `app.asar` Corpus (`2026-12-25`, `n=11`)

Offline read-only scan executed with `bundletrace --release` (`oxc-0.164.0`, zero binary execution, zero network calls during scanning) across `resources/app.asar` extracted from **11 official public OSS Electron release archives**. Two targets (`minbrowser/min@v1.35.8`, `ferdium/ferdium-app@v7.2.3`) were skipped because their selected Linux/Windows archives did not ship a standalone `resources/app.asar`.

- **Data file:** [`electron_asar_corpus_2026-12.json`](electron_asar_corpus_2026-12.json) · [Interactive Explorer](https://h4-labs.github.io/bundletrace/)
- **Reproduce:**
  ```bash
  python3 scripts/run_electron_corpus.py \
    --bin target/release/bundletrace \
    --cache-dir /tmp/bt-corpus/electron \
    --out-json docs/electron_asar_corpus_2026-12.json
  ```

## Aggregate Metrics

| Metric | Value |
|---|---:|
| Electron `app.asar` archives scanned | `11` (`2` skipped) |
| Total `app.asar` bytes | `630.99 MiB` |
| JS/TS files parsed | `13,968` |
| Sum of per-artifact wall-clock scan time | `3,863.92 ms` (`3.86 s`, `163.3 MiB/s`) |
| IPC channels extracted (`ipcMain` / `ipcRenderer` / `contextBridge`) | `545` |
| External hosts (`services`) / endpoints | `339` / `39` |
| Native / WASM binaries inside `app.asar` (`unsigned PE/Mach-O`) | `13` (`0`) |
| Cryptographic assets (`weak`) | `116` (`29`) |
| Crashes / panics | `0` |

## Per-App Summary (Cross-Referenced With Binary Fuse Auditing)

| Repository | Tag | `app.asar` | Wall ms | JS | IPC | Hosts | Ep | Bin | Maps | Crit | High |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `bitwarden/clients` | `desktop-v2026.11.2` | `92.4 MiB` | `465` | `102` | `91` | `48` | `1` | `4` | `7` | `0` | `0` |
| `gitify-app/gitify` | `v8.4.0` | `7.2 MiB` | `78` | `269` | `5` | `0` | `0` | `0` | `58` | `0` | `0` |
| `SpacingBat3/WebCord` | `v5.0.3` | `4.8 MiB` | `41` | `202` | `20` | `43` | `1` | `0` | `3` | `0` | `0` |
| `mattermost/desktop` | `v6.4.3` | `10.2 MiB` | `75` | `50` | `113` | `10` | `0` | `0` | `0` | `0` | `1` |
| `electron/fiddle` | `v0.39.0` | `20.9 MiB` | `242` | `89` | `22` | `26` | `2` | `0` | `1` | `0` | `1` |
| `jgraph/drawio-desktop` | `v33.0.9` | `79.7 MiB` | `923` | `662` | `29` | `58` | `0` | `0` | `0` | `0` | `1` |
| `sindresorhus/caprine` | `v2.61.0` | `22.3 MiB` | `103` | `3,767` | `4` | `18` | `0` | `0` | `213` | `0` | `2` |
| `Eugeny/tabby` | `v1.0.238` | `29.5 MiB` | `198` | `2,405` | `26` | `19` | `0` | `0` | `0` | `0` | `2` |
| `toeverything/AFFiNE` | `v0.27.4` | `113.3 MiB` | `578` | `1,401` | `17` | `32` | `17` | `1` | `0` | `0` | `2` |
| `triliumnext/Trilium` | `v0.109.0` | `147.3 MiB` | `860` | `1,702` | `147` | `63` | `18` | `8` | `0` | `0` | `6` |
| `RocketChat/Rocket.Chat.Electron` | `4.20.0` | `103.4 MiB` | `301` | `3,319` | `71` | `22` | `0` | `0` | `519` | `6` | `11` |

## Real-World False-Positive Fixes Driven by This Corpus

Auditing every `critical` and `high` finding directly against the `app.asar` source bytes caught two concrete false positives in `v0.2.0` (both fixed in `v0.3.0`):

1. **`triliumnext/Trilium` `BT-SEC-001` (`sk-SK` locale chunk):** the regex `\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b` matched a 23-character Slovak locale chunk filename (`./sk-SK-*.js`). Tightened to require `>= 40` alphanumeric characters for bare `sk-` keys or `>= 32` characters after `sk-proj-`/`sk-ant-`.
2. **`bitwarden/clients` `BT-CRYPTO-001` (`node-forge` helper):** bare 3-argument helper calls `createCipher(key, bits, true/false)` in `main.js:64959,64996` matched Node's deprecated `crypto.createCipher`. Narrowed to `*.crypto.createCipher` or 2-argument `createCipher("<alg>", pw)` — preserving real `node_modules/conf/index.js:138` hits in `Eugeny/tabby@v1.0.238` while clearing `bitwarden/clients` to `0` critical / `0` high.

## Verified Signals Requiring Maintainer Context (Not Claimed as Exploits)

- **`RocketChat/Rocket.Chat.Electron@4.20.0`:** 6 `new electron.BrowserWindow({...})` calls (`screenPickerWindow`, `documentViewerWindow`, `downloadsWindow`, `logViewerWindow`, `settingsWindow`, `videoCallWindow`) set `nodeIntegration: true` and `contextIsolation: false` (`app/main.js` lines `6841`, `10899`, `11601`, `12288`, `15905`, `17506`), plus `node_modules/@ewsjs/xhr` (`axios@1.6.0`, `CVE-2024-39338`) and `node_modules/archiver-utils` (`lodash@4.17.15`, `CVE-2021-23337`).
- **`triliumnext/Trilium@v0.109.0`:** `main.mjs:30` routes an `ipc:open-path` argument into `shell.openPath(...)` (review upstream path constraints).
- **`sindresorhus/caprine@v2.61.0`:** `node_modules/facebook-locales/package.json` pins `lodash@4.17.10` (`CVE-2021-23337`).
- **`toeverything/AFFiNE@v0.27.4` & `jgraph/drawio-desktop@v33.0.9`:** `BT-SC-UNICODE-001` hits (`U+E0067` tag character commonly used in flag emoji sequences and `U+202C`/`U+202A` bidi lookup tables) require offset inspection and are not claimed as malicious.
- **`BT-IPC-001` in minified main bundles:** intra-procedural checks flag handlers that delegate origin validation to an external helper function outside the inline callback body (e.g., `bitwarden/clients` `main.js`).
