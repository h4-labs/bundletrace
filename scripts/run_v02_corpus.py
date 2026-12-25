#!/usr/bin/env python3
"""Run bundletrace --release against an expanded multi-ecosystem public OSS corpus (v0.2).

Scans 60+ Open VSX (.vsix) extensions and 15 minified npm web bundles strictly offline,
recording aggregate inventory, bundler detection, native binary signing status,
AI/MCP transport markers, offline CVE matches, and timing metrics only.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import os
import subprocess
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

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
    # Wave 2 additions (dev tooling, languages, security, API, cloud, AI)
    ("biomejs", "biome"),
    ("vitest", "explorer"),
    ("svelte", "svelte-vscode"),
    ("vue", "volar"),
    ("astro-build", "astro-vscode"),
    ("denoland", "vscode-deno"),
    ("oven", "bun-vscode"),
    ("bufbuild", "vscode-buf"),
    ("ms-kubernetes-tools", "vscode-kubernetes-tools"),
    ("SonarSource", "sonarlint-vscode"),
    ("eamodio", "gitlens"),
    ("charliermarsh", "ruff"),
    ("astral-sh", "ty"),
    ("oxc", "oxc-vscode"),
    ("ziglang", "vscode-zig"),
    ("shd101wyy", "markdown-preview-enhanced"),
    ("alefragnani", "project-manager"),
    ("aaron-bond", "better-comments"),
    ("naumovs", "color-highlight"),
    ("oderwat", "indent-rainbow"),
    ("wayou", "vscode-todo-highlight"),
    ("mechatroner", "rainbow-csv"),
    ("redhat", "ansible"),
    ("github", "vscode-github-actions"),
    ("sourcegraph", "cody-ai"),
    ("tabnine", "tabnine-vscode"),
    ("amazonwebservices", "amazon-q-vscode"),
    ("snyk-security", "snyk-vulnerability-scanner"),
    ("semgrep", "semgrep"),
    ("kilocode", "kilo-code"),
]

# Deduplicate while preserving order
_seen = set()
OPENVSX_UNIQUE = []
for pair in OPENVSX_TARGETS:
    if pair not in _seen:
        _seen.add(pair)
        OPENVSX_UNIQUE.append(pair)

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
    ("d3@7.9.0", "https://cdn.jsdelivr.net/npm/d3@7.9.0/dist/d3.min.js", "d3.min.js"),
    ("three@0.172.0", "https://cdn.jsdelivr.net/npm/three@0.172.0/build/three.module.min.js", "three.min.js"),
    ("highlight.js@11.11.1", "https://cdn.jsdelivr.net/npm/@highlightjs/cdn-assets@11.11.1/highlight.min.js", "highlight.min.js"),
    ("socket.io-client@4.8.1", "https://cdn.jsdelivr.net/npm/socket.io-client@4.8.1/dist/socket.io.min.js", "socket.io.min.js"),
    ("vue@3.5.13", "https://cdn.jsdelivr.net/npm/vue@3.5.13/dist/vue.global.prod.js", "vue.prod.js"),
]


def http_get_json(url: str, timeout: int = 20) -> dict | None:
    req = urllib.request.Request(url, headers={"User-Agent": "bundletrace-corpus/0.2 (read-only research)"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None


def download_file(url: str, dest: str, max_bytes: int = 90 * 1024 * 1024, timeout: int = 45) -> int | None:
    req = urllib.request.Request(url, headers={"User-Agent": "bundletrace-corpus/0.2 (read-only research)"})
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


def run_scan(bin_path: str, artifact_path: str, timeout: int = 90) -> dict | None:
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


def summarize(name: str, eco: str, ver: str, sz: int, sha: str, rep: dict) -> dict:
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
    svcs = rep.get("external_services") or []
    native = rep.get("native_binaries") or []
    return {
        "name": name,
        "ecosystem": eco,
        "version": ver,
        "sizeBytes": sz,
        "sha256": sha,
        "wallMs": rep.get("_wall_ms", 0.0),
        "engineMs": (rep.get("stats") or {}).get("duration_ms", 0),
        "filesScanned": (rep.get("stats") or {}).get("files_scanned", 0),
        "jsParsed": (rep.get("stats") or {}).get("js_files_parsed", 0),
        "parseErrors": (rep.get("stats") or {}).get("parse_errors", 0),
        "bundlers": rep.get("bundlers") or [],
        "components": len(rep.get("components") or []),
        "nativeBinaries": len(native),
        "unsignedNative": sum(1 for n in native if "sig=missing" in n),
        "endpoints": len(rep.get("endpoints") or []),
        "externalServices": len(svcs),
        "aiProviderHosts": sum(1 for s in svcs if s.get("category") == "ai-provider"),
        "mcpHosts": sum(1 for s in svcs if s.get("category") == "mcp"),
        "ipcChannels": len(rep.get("ipc_channels") or []),
        "webmcpTools": len(rep.get("webmcp_tools") or []),
        "serverActions": len(rep.get("server_actions") or []),
        "cryptoAssets": len(crypto),
        "weakCrypto": sum(1 for c in crypto if c.get("is_weak")),
        "pqcVulnerable": sum(1 for c in crypto if c.get("pqc_status") == "vulnerable"),
        "wildcardActivation": bool(ext.get("has_wildcard_activation")),
        "startupActivation": bool(ext.get("has_startup_activation")),
        "findingsTotal": len(findings),
        "sevCounts": sev_counts,
        "ruleCounts": rule_counts,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--cache-dir", default="/tmp/bt-corpus")
    ap.add_argument("--out-json", default="docs/corpus_2026-12.json")
    ap.add_argument("--out-csv", default="docs/corpus_2026-12.csv.gz")
    args = ap.parse_args()

    os.makedirs(args.cache_dir, exist_ok=True)
    started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rows: list[dict] = []
    errors: list[dict] = []

    print(f"[corpus-v0.2] Targets: {len(OPENVSX_UNIQUE)} Open VSX + {len(NPM_WEB_BUNDLES)} npm web bundles", flush=True)

    for ns, ext_name in OPENVSX_UNIQUE:
        full_id = f"{ns}.{ext_name}"
        meta = http_get_json(f"https://open-vsx.org/api/{ns}/{ext_name}/latest")
        if not meta or "files" not in meta or "download" not in meta["files"]:
            errors.append({"target": full_id, "stage": "metadata"})
            continue
        ver = str(meta.get("version", "unknown"))
        local_path = os.path.join(args.cache_dir, f"{full_id}-{ver}.vsix")
        if not os.path.exists(local_path):
            if download_file(meta["files"]["download"], local_path) is None:
                errors.append({"target": full_id, "stage": "download"})
                continue
        sz = os.path.getsize(local_path)
        sha = sha256_file(local_path)
        rep = run_scan(args.bin, local_path)
        if rep is None:
            errors.append({"target": full_id, "stage": "scan"})
            continue
        row = summarize(full_id, "openvsx-vsix", ver, sz, sha, rep)
        rows.append(row)
        print(
            f"  [vsix] {full_id}@{ver}  {sz/1024/1024:.1f}M  {row['wallMs']:.0f}ms  "
            f"js={row['jsParsed']} bin={row['nativeBinaries']}(u={row['unsignedNative']}) "
            f"ai={row['aiProviderHosts']} svc={row['externalServices']} hi={row['sevCounts']['high']} crit={row['sevCounts']['critical']}",
            flush=True,
        )

    for label, url, fname in NPM_WEB_BUNDLES:
        local_path = os.path.join(args.cache_dir, fname)
        if not os.path.exists(local_path):
            if download_file(url, local_path, max_bytes=20 * 1024 * 1024) is None:
                errors.append({"target": label, "stage": "download"})
                continue
        sz = os.path.getsize(local_path)
        sha = sha256_file(local_path)
        rep = run_scan(args.bin, local_path)
        if rep is None:
            errors.append({"target": label, "stage": "scan"})
            continue
        name, ver = label.split("@", 1) if "@" in label else (label, "unknown")
        row = summarize(name, "npm-web-bundle", ver, sz, sha, rep)
        rows.append(row)
        print(f"  [web ] {label}  {sz/1024:.0f}K  {row['wallMs']:.0f}ms  comp={row['components']} svc={row['externalServices']}", flush=True)

    finished_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rule_totals: dict[str, int] = {}
    rule_presence: dict[str, int] = {}
    bundler_presence: dict[str, int] = {}
    for r in rows:
        for k, v in r["ruleCounts"].items():
            rule_totals[k] = rule_totals.get(k, 0) + v
            rule_presence[k] = rule_presence.get(k, 0) + 1
        for b in r["bundlers"]:
            bundler_presence[b] = bundler_presence.get(b, 0) + 1

    vsix_rows = [r for r in rows if r["ecosystem"] == "openvsx-vsix"]
    web_rows = [r for r in rows if r["ecosystem"] == "npm-web-bundle"]
    total_bytes = sum(r["sizeBytes"] for r in rows)

    summary = {
        "generatedAt": finished_at,
        "startedAt": started_at,
        "toolVersion": "0.2.0",
        "engine": "oxc-0.164.0",
        "artifactsScanned": len(rows),
        "vsixCount": len(vsix_rows),
        "webBundleCount": len(web_rows),
        "downloadOrScanErrors": len(errors),
        "errors": errors,
        "totals": {
            "artifactBytes": total_bytes,
            "artifactMiB": round(total_bytes / (1024 * 1024), 2),
            "jsFilesParsed": sum(r["jsParsed"] for r in rows),
            "parseErrors": sum(r["parseErrors"] for r in rows),
            "wallMsSum": round(sum(r["wallMs"] for r in rows), 2),
            "components": sum(r["components"] for r in rows),
            "nativeBinaries": sum(r["nativeBinaries"] for r in rows),
            "unsignedNative": sum(r["unsignedNative"] for r in rows),
            "endpoints": sum(r["endpoints"] for r in rows),
            "externalServices": sum(r["externalServices"] for r in rows),
            "aiProviderArtifacts": sum(1 for r in rows if r["aiProviderHosts"] > 0),
            "mcpArtifacts": sum(1 for r in rows if r["mcpHosts"] > 0 or r["ruleCounts"].get("BT-AI-001", 0) > 0),
            "cveMatchedArtifacts": sum(1 for r in rows if r["ruleCounts"].get("BT-CVE-001", 0) > 0),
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
            "weakCryptoArtifacts": sum(1 for r in rows if r["weakCrypto"] > 0),
        },
        "bundlerPresence": dict(sorted(bundler_presence.items(), key=lambda kv: (-kv[1], kv[0]))),
        "ruleTotals": dict(sorted(rule_totals.items(), key=lambda kv: (-kv[1], kv[0]))),
        "ruleArtifactPresence": dict(sorted(rule_presence.items(), key=lambda kv: (-kv[1], kv[0]))),
        "artifacts": sorted(rows, key=lambda r: (r["ecosystem"], r["name"])),
    }

    with open(args.out_json, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)

    fieldnames = [
        "name", "ecosystem", "version", "sizeBytes", "sha256", "wallMs", "engineMs",
        "filesScanned", "jsParsed", "parseErrors", "components", "nativeBinaries",
        "unsignedNative", "endpoints", "externalServices", "aiProviderHosts", "mcpHosts",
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
        f"[corpus-v0.2] DONE: {len(rows)} scanned ({len(vsix_rows)} vsix, {len(web_rows)} web), "
        f"{len(errors)} skipped/errors, {summary['totals']['artifactMiB']} MiB, "
        f"{summary['totals']['jsFilesParsed']} JS, {summary['totals']['nativeBinaries']} native bins "
        f"({summary['totals']['unsignedNative']} unsigned PE/Mach-O), "
        f"{summary['totals']['wallMsSum']:.0f} ms -> {args.out_json}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
