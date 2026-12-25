#!/usr/bin/env python3
"""Reproducible benchmark comparing bundletrace --release vs a naive Python zipfile+regex baseline."""

from __future__ import annotations

import argparse
import glob
import json
import os
import platform
import re
import statistics
import subprocess
import time
import zipfile


def detect_cpu() -> str:
    try:
        with open("/proc/cpuinfo", "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                if line.lower().startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or platform.machine()

URL_RE = re.compile(rb"https?://[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
CRYPTO_RE = re.compile(rb"\b(?:md5|sha1|createCipher|rc4)\b", re.IGNORECASE)


def py_baseline_scan(path: str) -> tuple[float, int, int]:
    t0 = time.perf_counter()
    urls = 0
    crypto = 0
    with zipfile.ZipFile(path, "r") as zf:
        for info in zf.infolist():
            if info.file_size > 32 * 1024 * 1024:
                continue
            if not info.filename.lower().endswith((".js", ".mjs", ".cjs")):
                continue
            data = zf.read(info)
            urls += len(URL_RE.findall(data))
            crypto += len(CRYPTO_RE.findall(data))
    return (time.perf_counter() - t0) * 1000.0, urls, crypto


def bundletrace_scan(bin_path: str, path: str) -> tuple[float, int]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        [bin_path, "scan", path, "--format", "json", "--log-level", "error"],
        capture_output=True,
        text=True,
        check=True,
    )
    dt = (time.perf_counter() - t0) * 1000.0
    rep = json.loads(proc.stdout)
    return dt, len(rep.get("findings") or [])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--cache-dir", default="/tmp/bt-corpus")
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--out-json", default="docs/bench_2026-12.json")
    args = ap.parse_args()

    patterns = [
        "esbenp.prettier-vscode-*.vsix",
        "eamodio.gitlens-*.vsix",
        "ms-python.python-*.vsix",
        "ritwickdey.liveserver-*.vsix",
        "saoudrizwan.claude-dev-*.vsix",
    ]
    rows = []
    for pat in patterns:
        matches = sorted(glob.glob(os.path.join(args.cache_dir, pat)))
        if not matches:
            continue
        p = matches[-1]
        sz_mib = round(os.path.getsize(p) / (1024 * 1024), 2)
        bt_times = [bundletrace_scan(args.bin, p)[0] for _ in range(args.runs)]
        py_times = [py_baseline_scan(p)[0] for _ in range(args.runs)]
        _, py_u, py_c = py_baseline_scan(p)
        bt_med = round(statistics.median(bt_times), 1)
        py_med = round(statistics.median(py_times), 1)
        rows.append({
            "artifact": os.path.basename(p),
            "sizeMiB": sz_mib,
            "runs": args.runs,
            "bundletraceMedianMs": bt_med,
            "pythonRegexMedianMs": py_med,
            "bundletraceThroughputMiBs": round(sz_mib / max(bt_med / 1000.0, 0.001), 1),
            "pythonRegexCryptoHits": py_c,
            "pythonRegexUrlHits": py_u,
            "note": "bundletrace parses full AST/scopes via oxc, computes SHA-256 digests, checks native binaries, CycloneDX/SBOM, taint, Unicode, and emits JSON; Python baseline only runs two raw byte regexes with zero AST or false-positive filtering.",
        })
        print(f"{os.path.basename(p):42s} {sz_mib:5.1f}M  bt={bt_med:6.1f}ms  py_regex={py_med:6.1f}ms", flush=True)

    with open(args.out_json, "w", encoding="utf-8") as fh:
        json.dump({"cpu": detect_cpu(), "platform": platform.platform(), "results": rows}, fh, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
