# Public OSS Browser Extension Corpus (`2026-12-25`, `n=8`)

> **Historical snapshot (`v0.3.0`):** Metrics below preserve the original `2026-12-25` run. For the later unified `n=113` `v0.7.0` sweep (`0.33 s` on this `n=8` set), see [`README.md`](../README.md#empirical-corpora-n113-total-across-4-ecosystems-2026-12-26).

Offline read-only scan executed with `bundletrace 0.3.0 --release` (`oxc-0.164.0`, zero network calls during scanning, zero execution) across **8 official public OSS browser extensions** (`.zip` releases, MV2/MV3). Two targets (`EFForg/privacybadger`, `bitwarden/clients` latest desktop release) did not include a standalone extension asset in that release.

- **Data file:** [`browser_ext_corpus_2026-12.json`](browser_ext_corpus_2026-12.json)
- **Reproduce:**
  ```bash
  python3 scripts/run_browser_ext_corpus.py \
    --bin target/release/bundletrace \
    --cache-dir /tmp/bt-corpus/browser-ext \
    --out-json docs/browser_ext_corpus_2026-12.json
  ```

## Aggregate Metrics

| Metric | Value |
|---|---:|
| Browser extensions scanned (`MV2` / `MV3`) | `8` (`4` MV2 / `4` MV3) |
| Total archive bytes | `27.11 MiB` |
| JS files parsed | `1,867` |
| Sum of per-artifact wall-clock scan time | `404.9 ms` (`0.40 s`, `67.0 MiB/s`) |
| External hosts (`services`) / endpoints | `220` / `40` |
| Crashes / panics | `0` |

## Per-Extension Summary

| Repository | Tag | MV | Size | Wall ms | JS | Hosts | Perms (API+Host) | Crit / High |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `gorhill/uBlock` | `1.78.2` | `2` | `4.2 MiB` | `48` | `213` | `5` | `10+0` | `0 / 0` |
| `darkreader/darkreader` | `v4.9.138` | `2` | `0.8 MiB` | `26` | `8` | `7` | `5+0` | `0 / 0` |
| `keepassxreboot/keepassxc-browser` | `1.10.5.1` | `3` | `1.0 MiB` | `18` | `46` | `44` | `12+3` | `0 / 0` |
| `violentmonkey/violentmonkey` | `v2.50.0` | `2` | `0.7 MiB` | `28` | `8` | `17` | `10+0` | `0 / 0` |
| `ghostery/ghostery-extension` | `v10.6.18` | `3` | `8.0 MiB` | `134` | `1,224` | `39` | `13+4` | `0 / 0` |
| `libredirect/browser_extension` | `v3.5.1` | `2` | `1.6 MiB` | `32` | `13` | `95` | `6+0` | `0 / 0` |
| `uBlockOrigin/uBOL-home` | `2026.1223.54` | `3` | `9.0 MiB` | `79` | `348` | `4` | `8+1` | `0 / 1` |
| `ajayyy/SponsorBlock` | `6.1.7` | `3` | `1.8 MiB` | `40` | `7` | `9` | `3+2` | `0 / 3` |

## Signal Review Notes

- **`uBlockOrigin/uBOL-home@2026.1223.54` (`BT-SC-UNICODE-001`):** `U+202D` in `lib/codemirror/cm6.bundle.ubol.min.js:1` (CodeMirror 6 bidi text handling; not claimed as malicious).
- **`ajayyy/SponsorBlock@6.1.7` (`BT-SEC-001`, redacted):** client-side `AIza...` Google API key pattern (`len=39`, value redacted) embedded across `js/{content,options,popup}.js`. Browser-shipped Google keys are commonly intentional public client keys; verify API/origin restrictions rather than treating them as leaked server secrets.
