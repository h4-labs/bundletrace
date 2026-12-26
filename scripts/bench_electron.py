#!/usr/bin/env python3
"""Reproducible benchmark comparing bundletrace --release vs a naive Python ASAR+regex baseline."""

from __future__ import annotations

import argparse
import glob
import json
import os
import platform
import re
import statistics
import struct
import subprocess
import time

URL_RE = re.compile(rb"https?://[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
IPC_RE = re.compile(rb"\bipc(?:Main|Renderer)\.(?:handle|on|invoke|send)\b")


def detect_cpu() -> str:
    try:
        with open("/proc/cpuinfo", "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                if line.lower().startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or platform.machine()


def iter_asar_js(node: dict, prefix: str = ""):
    files = node.get("files") or {}
    for name, meta in files.items():
        path = f"{prefix}/{name}" if prefix else name
        if "files" in meta:
            yield from iter_asar_js(meta, path)
        elif not meta.get("unpacked") and name.lower().endswith((".js", ".mjs", ".cjs")):
            size = int(meta.get("size") or 0)
            if 0 < size <= 32 * 1024 * 1024:
                yield int(meta.get("offset") or 0), size


def py_asar_baseline(path: str) -> tuple[float, int, int]:
    t0 = time.perf_counter()
    urls = 0
    ipcs = 0
    with open(path, "rb") as fh:
        prefix = fh.read(16)
        _, hdr_wrap, _, hlen = struct.unpack("<IIII", prefix)
        hdr = json.loads(fh.read(hlen).decode("utf-8"))
        base = 8 + hdr_wrap
        for off, size in iter_asar_js(hdr):
            fh.seek(base + off)
            blob = fh.read(size)
            urls += len(URL_RE.findall(blob))
            ipcs += len(IPC_RE.findall(blob))
    return (time.perf_counter() - t0) * 1000.0, urls, ipcs


def bt_scan(bin_path: str, path: str) -> float:
    t0 = time.perf_counter()
    subprocess.run(
        [bin_path, "scan", path, "--format", "json", "--log-level", "error"],
        capture_output=True,
        check=True,
    )
    return (time.perf_counter() - t0) * 1000.0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--cache-dir", default="/tmp/bt-corpus/electron")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--out-json", default="docs/bench_electron_2026-12.json")
    args = ap.parse_args()

    patterns = [
        "gitify-app__gitify-*.app.asar",
        "RocketChat__Rocket.Chat.Electron-*.app.asar",
        "bitwarden__clients-*.app.asar",
        "triliumnext__Trilium-*.app.asar",
        "CherryHQ__cherry-studio-*.app.asar",
        "usebruno__bruno-*.app.asar",
    ]
    rows = []
    for pat in patterns:
        ms = sorted(glob.glob(os.path.join(args.cache_dir, pat)))
        if not ms:
            continue
        p = ms[-1]
        sz_mib = round(os.path.getsize(p) / (1024 * 1024), 2)
        bt_times = [bt_scan(args.bin, p) for _ in range(args.runs)]
        py_times = [py_asar_baseline(p)[0] for _ in range(args.runs)]
        _, u, ipc = py_asar_baseline(p)
        bt_med = round(statistics.median(bt_times), 1)
        py_med = round(statistics.median(py_times), 1)
        rows.append({
            "artifact": os.path.basename(p),
            "sizeMiB": sz_mib,
            "runs": args.runs,
            "bundletraceMedianMs": bt_med,
            "pythonAsarRegexMedianMs": py_med,
            "bundletraceThroughputMiBs": round(sz_mib / max(bt_med / 1000.0, 0.001), 1),
            "speedupVsPython": round(py_med / max(bt_med, 0.1), 2),
            "pythonRegexUrlHits": u,
            "pythonRegexIpcHits": ipc,
        })
        print(
            f"{os.path.basename(p):50s} {sz_mib:5.1f}M  bt={bt_med:6.1f}ms  "
            f"py={py_med:6.1f}ms  ({py_med/max(bt_med,0.1):.2f}x)",
            flush=True,
        )

    out = {
        "cpu": detect_cpu(),
        "platform": platform.platform(),
        "note": "bundletrace parses full JS AST via oxc, pairs cross-file IPC bridges, checks 9 CVEs, taint, Unicode, native headers, CBOM/SBOM/SHA-256, and emits JSON; Python baseline reads ASAR JS entries and runs 2 raw byte regexes only.",
        "results": rows,
    }
    with open(args.out_json, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
