#!/usr/bin/env python3
"""Run bundletrace --release read-only against a reproducible corpus of public OSS VSIX extensions and npm/web bundles.

Downloads artifacts into --cache-dir (outside git), scans offline with bundletrace,
records aggregate metrics + SHA-256 digests only (never raw secrets or source bodies),
and emits summary JSON + anonymized CSV.gz.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

# 40 well-known public Open VSX extensions across dev, git, AI, themes, languages, cloud, and security.
OPENVSX_TARGETS = [
    ("esbenp", "prettier-vscode"),
    ("dbaeumer", "vscode-eslint"),
    ("eamodio", "gitlens"),
    ("pkief", "material-icon-theme"),
    ("streetsidesoftware", "code-spell-checker"),
    ("bradlc", "vscode-tailwindcss"),
    ("formulahendry", "auto-rename-tag"),
    ("christian-kohler", "path-intellisense"),
    ("usernamehw", "errorlens"),
    ("gruntfuggly", "todo-tree"),
    ("humao", "rest-client"),
    ("rangav", "vscode-thunder-client"),
    ("redhat", "vscode-yaml"),
    ("redhat", "vscode-xml"),
    ("redhat", "java"),
    ("golang", "go"),
    ("rust-lang", "rust-analyzer"),
    ("ms-python", "python"),
    ("ms-python", "debugpy"),
    ("ms-azuretools", "vscode-docker"),
    ("hashicorp", "terraform"),
    ("prisma", "prisma"),
    ("graphql", "vscode-graphql"),
    ("editorconfig", "editorconfig"),
    ("tamasfe", "even-better-toml"),
    ("yzhang", "markdown-all-in-one"),
    ("davidanson", "vscode-markdownlint"),
    ("bierner", "markdown-mermaid"),
    ("mhutchie", "git-graph"),
    ("donjayamanne", "githistory"),
    ("wix", "vscode-import-cost"),
    ("ritwickdey", "liveserver"),
    ("mikestead", "dotenv"),
    ("irongeek", "vscode-env"),
    ("cweijan", "vscode-database-client2"),
    ("mtxr", "sqltools"),
    ("continue", "continue"),
    ("saoudrizwan", "claude-dev"),
    ("rooveterinaryinc", "roo-cline"),
    ("sst-dev", "opencode"),
]

# Additional public OSS minified JS bundles (jsdelivr / npm dist) for WebBundle coverage.
NPM_WEB_BUNDLES = [
    ("react-dom@19.1.0", "https://cdn.jsdelivr.net/npm/react-dom@19.1.0/cjs/react-dom-client.production.js", "react-dom-client.js"),
    ("axios@1.12.2", "https://cdn.jsdelivr.net/npm/axios@1.12.2/dist/axios.min.js", "axios.min.js"),
    ("lodash@4.17.21", "https://cdn.jsdelivr.net/npm/lodash@4.17.21/lodash.min.js", "lodash.min.js"),
    ("zod@3.24.2", "https://cdn.jsdelivr.net/npm/zod@3.24.2/lib/index.umd.js", "zod.umd.js"),
    ("dompurify@3.2.4", "https://cdn.jsdelivr.net/npm/dompurify@3.2.4/dist/purify.min.js", "purify.min.js"),
    ("chart.js@4.4.8", "https://cdn.jsdelivr.net/npm/chart.js@4.4.8/dist/chart.umd.min.js", "chart.umd.min.js"),
    ("marked@15.0.7", "https://cdn.jsdelivr.net/npm/marked@15.0.7/marked.min.js", "marked.min.js"),
    ("crypto-js@4.2.0", "https://cdn.jsdelivr.net/npm/crypto-js@4.2.0/crypto-js.min.js", "crypto-js.min.js"),
    ("firebase-app@11.4.0", "https://cdn.jsdelivr.net/npm/firebase@11.4.0/firebase-app-compat.js", "firebase-app.js"),
    ("supabase-js@2.49.1", "https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2.49.1/dist/umd/supabase.js", "supabase.js"),
]


def http_get_json(url: str, timeout: int = 20) -> dict | None:
    req = urllib.request.Request(url, headers={"User-Agent": "bundletrace-corpus/0.1 (read-only research)"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None


def download_file(url: str, dest: str, max_bytes: int = 80 * 1024 * 1024, timeout: int = 40) -> int | None:
    req = urllib.request.Request(url, headers={"User-Agent": "bundletrace-corpus/0.1 (read-only research)"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            total = 0
            with open(dest, "wb") as fh:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        fh.close()
                        os.remove(dest)
                        return None
                    fh.write(chunk)
            return total
    except (urllib.error.URLError, TimeoutError, OSError):
        if os.path.exists(dest):
            os.remove(dest)
        return None


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_scan(bin_path: str, artifact_path: str, timeout: int = 60) -> dict | None:
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            [bin_path, "scan", artifact_path, "--format", "json", "--log-level", "error"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None
    wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    try:
        rep = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None
    rep["_wall_ms"] = wall_ms
    return rep


def summarize_report(name: str, ecosystem: str, version: str, file_size: int, file_sha: str, rep: dict) -> dict:
    findings = rep.get("findings") or []
    rule_counts: dict[str, int] = {}
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        r = f.get("rule_id", "unknown")
        rule_counts[r] = rule_counts.get(r, 0) + 1
        s = f.get("severity", "info")
        if s in sev_counts:
            sev_counts[s] += 1
    ext = rep.get("extension") or {}
    crypto = rep.get("crypto_assets") or []
    weak_crypto = sum(1 for c in crypto if c.get("is_weak"))
    pqc_vuln = sum(1 for c in crypto if c.get("pqc_status") == "vulnerable")
    stats = rep.get("stats") or {}
    return {
        "name": name,
        "ecosystem": ecosystem,
        "version": version,
        "artifactKind": rep.get("artifact_kind"),
        "sizeBytes": file_size,
        "sha256": file_sha,
        "wallMs": rep.get("_wall_ms", 0.0),
        "engineMs": stats.get("duration_ms", 0),
        "filesScanned": stats.get("files_scanned", 0),
        "jsParsed": stats.get("js_files_parsed", 0),
        "parseErrors": stats.get("parse_errors", 0),
        "components": len(rep.get("components") or []),
        "endpoints": len(rep.get("endpoints") or []),
        "externalServices": len(rep.get("external_services") or []),
        "serviceCategories": sorted({s.get("category", "unknown") for s in (rep.get("external_services") or [])}),
        "ipcChannels": len(rep.get("ipc_channels") or []),
        "webmcpTools": len(rep.get("webmcp_tools") or []),
        "serverActions": len(rep.get("server_actions") or []),
        "cryptoAssets": len(crypto),
        "weakCrypto": weak_crypto,
        "pqcVulnerable": pqc_vuln,
        "wildcardActivation": bool(ext.get("has_wildcard_activation")),
        "startupActivation": bool(ext.get("has_startup_activation")),
        "findingsTotal": len(findings),
        "sevCounts": sev_counts,
        "ruleCounts": rule_counts,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True, help="Path to release bundletrace binary")
    ap.add_argument("--cache-dir", default="/tmp/bt-corpus")
    ap.add_argument("--out-json", default="docs/corpus_2026-12.json")
    ap.add_argument("--out-csv", default="docs/corpus_2026-12.csv.gz")
    ap.add_argument("--limit-ext", type=int, default=40)
    args = ap.parse_args()

    os.makedirs(args.cache_dir, exist_ok=True)
    os.makedirs(os.path.dirname(args.out_json) or ".", exist_ok=True)

    started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rows: list[dict] = []
    errors: list[dict] = []

    print(f"[corpus] Scanning up to {args.limit_ext} Open VSX extensions + {len(NPM_WEB_BUNDLES)} OSS web bundles...", flush=True)

    for ns, ext_name in OPENVSX_TARGETS[: args.limit_ext]:
        full_id = f"{ns}.{ext_name}"
        meta = http_get_json(f"https://open-vsx.org/api/{ns}/{ext_name}/latest")
        if not meta or "files" not in meta or "download" not in meta["files"]:
            errors.append({"target": full_id, "stage": "metadata"})
            continue
        ver = str(meta.get("version", "unknown"))
        dl_url = meta["files"]["download"]
        local_path = os.path.join(args.cache_dir, f"{full_id}-{ver}.vsix")
        if not os.path.exists(local_path):
            sz = download_file(dl_url, local_path)
            if sz is None:
                errors.append({"target": full_id, "stage": "download"})
                continue
        sz = os.path.getsize(local_path)
        digest = sha256_file(local_path)
        rep = run_scan(args.bin, local_path)
        if rep is None:
            errors.append({"target": full_id, "stage": "scan"})
            continue
        row = summarize_report(full_id, "openvsx-vsix", ver, sz, digest, rep)
        rows.append(row)
        print(
            f"  [vsix] {full_id}@{ver}  {sz/1024/1024:.1f} MiB  {row['wallMs']:.0f} ms  "
            f"js={row['jsParsed']} ep={row['endpoints']} svc={row['externalServices']} "
            f"crypto={row['cryptoAssets']} hi={row['sevCounts']['high']} crit={row['sevCounts']['critical']}",
            flush=True,
        )

    for label, url, fname in NPM_WEB_BUNDLES:
        local_path = os.path.join(args.cache_dir, fname)
        if not os.path.exists(local_path):
            sz = download_file(url, local_path, max_bytes=20 * 1024 * 1024)
            if sz is None:
                errors.append({"target": label, "stage": "download"})
                continue
        sz = os.path.getsize(local_path)
        digest = sha256_file(local_path)
        rep = run_scan(args.bin, local_path)
        if rep is None:
            errors.append({"target": label, "stage": "scan"})
            continue
        name, ver = label.split("@", 1) if "@" in label else (label, "unknown")
        row = summarize_report(name, "npm-web-bundle", ver, sz, digest, rep)
        rows.append(row)
        print(
            f"  [web ] {label}  {sz/1024:.0f} KiB  {row['wallMs']:.0f} ms  "
            f"ep={row['endpoints']} svc={row['externalServices']} crypto={row['cryptoAssets']} "
            f"hi={row['sevCounts']['high']}",
            flush=True,
        )

    finished_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Aggregate statistics across completed scans.
    rule_totals: dict[str, int] = {}
    rule_artifact_presence: dict[str, int] = {}
    total_bytes = sum(r["sizeBytes"] for r in rows)
    total_js = sum(r["jsParsed"] for r in rows)
    total_parse_err = sum(r["parseErrors"] for r in rows)
    total_wall_ms = round(sum(r["wallMs"] for r in rows), 2)
    vsix_rows = [r for r in rows if r["ecosystem"] == "openvsx-vsix"]
    web_rows = [r for r in rows if r["ecosystem"] == "npm-web-bundle"]

    for r in rows:
        for rule_id, cnt in r["ruleCounts"].items():
            rule_totals[rule_id] = rule_totals.get(rule_id, 0) + cnt
            rule_artifact_presence[rule_id] = rule_artifact_presence.get(rule_id, 0) + 1

    summary = {
        "generatedAt": finished_at,
        "startedAt": started_at,
        "toolVersion": "0.1.0",
        "engine": "oxc-0.164.0",
        "artifactsScanned": len(rows),
        "vsixCount": len(vsix_rows),
        "webBundleCount": len(web_rows),
        "downloadOrScanErrors": len(errors),
        "errors": errors,
        "totals": {
            "artifactBytes": total_bytes,
            "artifactMiB": round(total_bytes / (1024 * 1024), 2),
            "jsFilesParsed": total_js,
            "parseErrors": total_parse_err,
            "wallMsSum": total_wall_ms,
            "components": sum(r["components"] for r in rows),
            "endpoints": sum(r["endpoints"] for r in rows),
            "externalServices": sum(r["externalServices"] for r in rows),
            "ipcChannels": sum(r["ipcChannels"] for r in rows),
            "webmcpTools": sum(r["webmcpTools"] for r in rows),
            "serverActions": sum(r["serverActions"] for r in rows),
            "cryptoAssets": sum(r["cryptoAssets"] for r in rows),
            "weakCrypto": sum(r["weakCrypto"] for r in rows),
            "pqcVulnerable": sum(r["pqcVulnerable"] for r in rows),
            "findings": sum(r["findingsTotal"] for r in rows),
            "wildcardActivationVsix": sum(1 for r in vsix_rows if r["wildcardActivation"]),
            "startupActivationVsix": sum(1 for r in vsix_rows if r["startupActivation"]),
            "unicodeFlaggedArtifacts": sum(1 for r in rows if r["ruleCounts"].get("BT-SC-UNICODE-001", 0) > 0),
            "rawIpFlaggedArtifacts": sum(1 for r in rows if r["ruleCounts"].get("BT-SC-RAWIP-001", 0) > 0),
            "plaintextUrlArtifacts": sum(1 for r in rows if r["ruleCounts"].get("BT-SC-PLAINTEXT-001", 0) > 0),
            "envDumpArtifacts": sum(1 for r in rows if r["ruleCounts"].get("BT-SC-ENVDUMP-001", 0) > 0),
            "weakCryptoArtifacts": sum(1 for r in rows if r["weakCrypto"] > 0),
        },
        "ruleTotals": dict(sorted(rule_totals.items(), key=lambda kv: (-kv[1], kv[0]))),
        "ruleArtifactPresence": dict(sorted(rule_artifact_presence.items(), key=lambda kv: (-kv[1], kv[0]))),
        "artifacts": sorted(rows, key=lambda r: (r["ecosystem"], r["name"])),
    }

    with open(args.out_json, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)

    fieldnames = [
        "name", "ecosystem", "version", "sizeBytes", "sha256", "wallMs", "engineMs",
        "filesScanned", "jsParsed", "parseErrors", "components", "endpoints",
        "externalServices", "ipcChannels", "webmcpTools", "serverActions",
        "cryptoAssets", "weakCrypto", "pqcVulnerable", "wildcardActivation",
        "startupActivation", "findingsTotal", "critical", "high", "medium", "low", "info",
    ]
    with gzip.open(args.out_csv, "wt", encoding="utf-8", newline="") as gz:
        w = csv.DictWriter(gz, fieldnames=fieldnames)
        w.writeheader()
        for r in summary["artifacts"]:
            row = {k: r.get(k, "") for k in fieldnames}
            row.update(r["sevCounts"])
            w.writerow(row)

    print(
        f"[corpus] DONE: {len(rows)} scanned ({len(vsix_rows)} vsix, {len(web_rows)} web), "
        f"{len(errors)} errors, {summary['totals']['artifactMiB']} MiB, {total_js} JS parsed, "
        f"{total_wall_ms:.0f} ms total -> {args.out_json}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
