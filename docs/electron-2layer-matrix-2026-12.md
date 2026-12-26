# Two-Layer Electron Security Matrix (`asar-census` × `bundletrace`)

Combines binary-layer Fuse v1 configuration from `asar-census` (`electron_scorecard_2026-12-23.json`) with AST/IPC/CBOM/CVE/sourcemap analysis inside `resources/app.asar` from `bundletrace`.

| Repository | Electron | `RunAsNode` | `AsarInt` | `OnlyAsar` | IPC | Hosts | Bin | Maps | BT Crit / High |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `electron/fiddle` | `40.8.5` | `DISABLED` | `DISABLED` | `ENABLED` | `22` | `26` | `0` | `1` | `0 / 1` |
| `gitify-app/gitify` | `45.8.1` | `DISABLED` | `ENABLED` | `ENABLED` | `5` | `0` | `0` | `58` | `0 / 0` |
| `SpacingBat3/WebCord` | `45.8.2` | `DISABLED` | `DISABLED` | `ENABLED` | `20` | `43` | `0` | `3` | `0 / 1` |
| `sindresorhus/caprine` | `29.0.1` | `ENABLED` | `DISABLED` | `DISABLED` | `4` | `18` | `0` | `213` | `0 / 4` |
| `triliumnext/Trilium` | `45.4.1` | `DISABLED` | `ENABLED` | `ENABLED` | `147` | `63` | `8` | `0` | `0 / 9` |
| `mattermost/desktop` | `45.2.1` | `DISABLED` | `DISABLED` | `ENABLED` | `113` | `10` | `0` | `0` | `0 / 1` |
| `jgraph/drawio-desktop` | `45.8.2` | `DISABLED` | `DISABLED` | `ENABLED` | `29` | `58` | `0` | `0` | `0 / 1` |
| `RocketChat/Rocket.Chat.Electron` | `43.9.2` | `DISABLED` | `ENABLED` | `ENABLED` | `71` | `22` | `0` | `519` | `6 / 12` |
| `bitwarden/clients` | `45.4.1` | `DISABLED` | `ENABLED` | `ENABLED` | `91` | `48` | `4` | `7` | `0 / 1` |
| `Eugeny/tabby` | `43.7.0` | `DISABLED` | `DISABLED` | `DISABLED` | `26` | `19` | `0` | `0` | `0 / 3` |
| `ferdium/ferdium-app` | `43.3.0` | `ENABLED` | `ENABLED` | `ENABLED` | `56` | `26` | `0` | `163` | `0 / 7` |
| `toeverything/AFFiNE` | `39.8.10` | `DISABLED` | `ENABLED` | `ENABLED` | `17` | `32` | `1` | `0` | `0 / 1` |
| `usebruno/bruno` | `43.8.4` | `ENABLED` | `DISABLED` | `DISABLED` | `0` | `26` | `1` | `1240` | `0 / 0` |
| `CherryHQ/cherry-studio` | `45.8.2` | `ENABLED` | `DISABLED` | `DISABLED` | `4` | `94` | `0` | `0` | `0 / 0` |
| `logseq/logseq` | `42.11.16` | `ENABLED` | `DISABLED` | `DISABLED` | `16` | `49` | `1` | `0` | `0 / 1` |
| `laurent22/joplin` | `42.11.18` | `ENABLED` | `DISABLED` | `DISABLED` | `60` | `50` | `5` | `53` | `0 / 11` |
| `mifi/lossless-cut` | `42.11.15` | `DISABLED` | `ENABLED` | `ENABLED` | `15` | `24` | `9` | `108` | `1 / 3` |
| `standardnotes/app` | `35.2.0` | `ENABLED` | `DISABLED` | `DISABLED` | `24` | `36` | `0` | `770` | `0 / 5` |
| `marktext/marktext` | `45.0.0` | `ENABLED` | `DISABLED` | `DISABLED` | `8` | `52` | `0` | `0` | `0 / 0` |
| `vercel/hyper` | `20.3.6` | `ENABLED` | `DISABLED` | `DISABLED` | `21` | `3` | `4` | `9` | `0 / 8` |
| `ytmdesktop/ytmdesktop` | `45.0.0` | `DISABLED` | `ENABLED` | `ENABLED` | `83` | `0` | `0` | `0` | `0 / 1` |
| `upscayl/upscayl` | `27.3.10` | `ENABLED` | `DISABLED` | `DISABLED` | `5` | `23` | `0` | `337` | `0 / 1` |

Note: `asar-census` and `bundletrace` tags may differ slightly when an upstream app released a patch version between audits; each column cites its source dataset tag in [`electron_2layer_matrix_2026-12.json`](electron_2layer_matrix_2026-12.json).
