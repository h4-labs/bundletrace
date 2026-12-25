# Two-Layer Electron Security Matrix (`asar-census` × `bundletrace`)

Combines binary-layer Fuse v1 configuration from `asar-census` (`electron_scorecard_2026-12-23.json`) with AST/IPC/CBOM/CVE/sourcemap analysis inside `resources/app.asar` from `bundletrace`.

| Repository | Electron | `RunAsNode` | `AsarInt` | `OnlyAsar` | IPC | Hosts | Bin | Maps | BT Crit / High |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `electron/fiddle` | `40.8.5` | `DISABLED` | `DISABLED` | `ENABLED` | `22` | `26` | `0` | `1` | `0 / 1` |
| `gitify-app/gitify` | `45.8.1` | `DISABLED` | `ENABLED` | `ENABLED` | `5` | `0` | `0` | `58` | `0 / 0` |
| `SpacingBat3/WebCord` | `45.8.2` | `DISABLED` | `DISABLED` | `ENABLED` | `20` | `43` | `0` | `3` | `0 / 0` |
| `sindresorhus/caprine` | `29.0.1` | `ENABLED` | `DISABLED` | `DISABLED` | `4` | `18` | `0` | `213` | `0 / 2` |
| `triliumnext/Trilium` | `45.4.1` | `DISABLED` | `ENABLED` | `ENABLED` | `147` | `63` | `8` | `0` | `0 / 6` |
| `mattermost/desktop` | `45.2.1` | `DISABLED` | `DISABLED` | `ENABLED` | `113` | `10` | `0` | `0` | `0 / 1` |
| `jgraph/drawio-desktop` | `45.8.2` | `DISABLED` | `DISABLED` | `ENABLED` | `29` | `58` | `0` | `0` | `0 / 1` |
| `RocketChat/Rocket.Chat.Electron` | `43.9.2` | `DISABLED` | `ENABLED` | `ENABLED` | `71` | `22` | `0` | `519` | `6 / 11` |
| `bitwarden/clients` | `45.4.1` | `DISABLED` | `ENABLED` | `ENABLED` | `91` | `48` | `4` | `7` | `0 / 0` |
| `Eugeny/tabby` | `43.7.0` | `DISABLED` | `DISABLED` | `DISABLED` | `26` | `19` | `0` | `0` | `0 / 2` |
| `toeverything/AFFiNE` | `39.8.10` | `DISABLED` | `ENABLED` | `ENABLED` | `17` | `32` | `1` | `0` | `0 / 2` |

Note: `asar-census` and `bundletrace` tags may differ slightly when an upstream app released a patch version between audits; each column cites its source dataset tag in [`electron_2layer_matrix_2026-12.json`](electron_2layer_matrix_2026-12.json).
