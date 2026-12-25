#!/usr/bin/env python3
"""Join binary-layer Electron audits (asar-census) with AST/SBOM app.asar audits (bundletrace)."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bundletrace-json", default="docs/electron_asar_corpus_2026-12.json")
    ap.add_argument("--scorecard-json", default="/mnt/e/independencias para #1/repos/asar-census/docs/electron_scorecard_2026-12-23.json")
    ap.add_argument("--out-md", default="docs/electron-2layer-matrix-2026-12.md")
    ap.add_argument("--out-json", default="docs/electron_2layer_matrix_2026-12.json")
    args = ap.parse_args()

    bt = json.load(open(args.bundletrace_json, "r", encoding="utf-8"))
    ac = json.load(open(args.scorecard_json, "r", encoding="utf-8"))
    ac_by_repo = {}
    for row in ac.get("results") or []:
        repo = str(row.get("repo") or "").lower()
        # Prefer Linux/Windows entry when multiple platforms exist, else keep first.
        if repo not in ac_by_repo or row.get("platform") == "linux":
            ac_by_repo[repo] = row

    joined = []
    for a in bt.get("apps") or []:
        key = a["repo"].lower()
        b = ac_by_repo.get(key)
        fuses = (b or {}).get("fuses") or {}
        joined.append({
            "repo": a["repo"],
            "bundletraceTag": a["tag"],
            "asarCensusTag": (b or {}).get("tag"),
            "electronVersion": (b or {}).get("electronVersion"),
            "runAsNode": fuses.get("RunAsNode"),
            "asarIntegrityFuse": fuses.get("EnableEmbeddedAsarIntegrityValidation"),
            "onlyLoadFromAsar": fuses.get("OnlyLoadAppFromAsar"),
            "ipcChannels": a["ipcChannels"],
            "externalServices": a["externalServices"],
            "nativeOrWasmBins": a["nativeBinaries"],
            "sourcemaps": (a.get("ruleCounts") or {}).get("BT-MAP-001", 0),
            "btCritical": a["sevCounts"]["critical"],
            "btHigh": a["sevCounts"]["high"],
            "btRules": a.get("ruleCounts") or {},
        })

    payload = {
        "generatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "appsMatched": sum(1 for r in joined if r["asarCensusTag"] is not None),
        "totalApps": len(joined),
        "rows": joined,
    }
    with open(args.out_json, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)

    lines = [
        "# Two-Layer Electron Security Matrix (`asar-census` × `bundletrace`)",
        "",
        "Combines binary-layer Fuse v1 configuration from `asar-census` (`electron_scorecard_2026-12-23.json`) with AST/IPC/CBOM/CVE/sourcemap analysis inside `resources/app.asar` from `bundletrace`.",
        "",
        "| Repository | Electron | `RunAsNode` | `AsarInt` | `OnlyAsar` | IPC | Hosts | Bin | Maps | BT Crit / High |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in joined:
        lines.append(
            f"| `{r['repo']}` | `{r['electronVersion'] or 'n/a'}` | "
            f"`{r['runAsNode'] or 'n/a'}` | `{r['asarIntegrityFuse'] or 'n/a'}` | `{r['onlyLoadFromAsar'] or 'n/a'}` | "
            f"`{r['ipcChannels']}` | `{r['externalServices']}` | `{r['nativeOrWasmBins']}` | `{r['sourcemaps']}` | "
            f"`{r['btCritical']} / {r['btHigh']}` |"
        )
    lines.extend([
        "",
        "Note: `asar-census` and `bundletrace` tags may differ slightly when an upstream app released a patch version between audits; each column cites its source dataset tag in [`electron_2layer_matrix_2026-12.json`](electron_2layer_matrix_2026-12.json).",
    ])
    with open(args.out_md, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"[2layer] DONE: {payload['appsMatched']}/{payload['totalApps']} matched -> {args.out_md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
