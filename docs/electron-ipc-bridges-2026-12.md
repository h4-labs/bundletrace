# Cross-File Electron IPC Bridge Audit (`2026-12-26`, `n=22`)

Offline pairing of renderer/preload IPC callers (`ipcRenderer.invoke`, `send`, `sendSync`) with main-process handlers (`ipcMain.handle`, `on`) across **22 public OSS Electron `app.asar` archives** using `bundletrace v0.7.0` (`crates/bt-js/src/ipc_graph.rs`).

## Aggregate Totals

| Metric | Value |
|---|---:|
| Electron `app.asar` apps scanned | `22` |
| Raw IPC call sites (`ipc_channels`) | `837` |
| Distinct cross-file IPC bridges (`ipc_bridges`) | `464` |
| Paired (`renderer <-> main`) | `163` |
| Orphan handlers (`main` only; may be dynamic/preload-wrapped) | `59` |
| Dangling callers (`renderer` only; may use dynamic/split handlers) | `242` |
| Payload-bearing privileged-sink bridges lacking `senderFrame`/`getURL` check (`BT-IPC-003`) | `7` across `4` apps |

## Precision Filter (`has_payload_arg`)

Initial prototype testing flagged `9` `BT-IPC-003` hits. Manual source inspection revealed `2` zero-argument handlers opening hardcoded URLs:
- `electron/fiddle` `.webpack/static/show-me/shell/main.js:20` (`ipc:open-github` → `shell.openExternal('https://github.com')`)
- `ytmdesktop/ytmdesktop` `.vite/main/index.cjs:407` (`ipc:lastfm:authenticate` → fixed Last.fm OAuth URL)

Gating `BT-IPC-003` on `callback_param_count(handler) >= 2 || taint_confirmed` (counting destructured parameters like `(event, {url, serviceId})`) eliminated both zero-argument false positives while preserving all payload-bearing hits.

## Remaining `BT-IPC-003` Signals (Requiring Manual Context)

| Repository | Location | Channel | Severity / Confidence | Sink Hints | Context Note |
|---|---|---|---|---|---|
| `vercel/hyper` | `plugins.js:454` | `child_process.exec` | `high / heuristic` | `child_process` | Forwards `args.command, args.options` to `promisify(child_process.exec)`. Intentional plugin terminal design, but expands renderer/plugin XSS blast radius if reached. |
| `vercel/hyper` | `plugins.js:458` | `child_process.execFile` | `high / heuristic` | `child_process` | Forwards `file, args, options` to `promisify(child_process.execFile)`. |
| `triliumnext/Trilium` | `main.mjs:30` | `open-path` | `high / high` | `shell.openPath`, `taint:BT-TAINT-SHELL-001` | Calls custom validation helpers (`NI(...)`, `LI(...)`) before `shell.openPath`; static check cannot prove bypassability. |
| `triliumnext/Trilium` | `main.mjs:30` | `open-external` | `high / heuristic` | `shell.openExternal` | Calls custom URL helper `Tm(e)` before `shell.openExternal`. |
| `triliumnext/Trilium` | `main.mjs:83` | `save-pdf` | `high / heuristic` | `.writeFile(`, `shell.openPath` | Uses `dialog.showSaveDialogSync` to select destination before saving/opening PDF. |
| `ferdium/ferdium-app` | `index.js:1` | `open-browser-window` | `high / heuristic` | `.loadURL(` | Opens a child `BrowserWindow` using caller-supplied `{url, serviceId}`. |
| `bitwarden/clients` | `main.js:133784` | `launchUri` | `high / heuristic` | `shell.openExternal` | Passes `uri` through `this.shell.openExternal(uri, safe_urls_1.UrlType.CipherUri)`; custom allowlist wrapper requires review before claiming risk. |

## Limitations

- Pairing uses static string-literal channel names only; dynamically concatenated or variable-backed channel names appear as `orphan-handler` or `dangling-caller`.
- `has_sender_check` detects `senderFrame`, `sender.getURL`, and `validateSender` inside the handler body; out-of-line helpers (`Tm`, `NI`, `safe_urls`) are not inter-procedurally proven safe or unsafe.
- SARIF 2.1.0 output attaches `relatedLocations` linking main-process handlers to matched renderer/preload callers (`0` errors vs `sarif-schema-2.1.0.json`).
