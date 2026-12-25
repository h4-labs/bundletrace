#!/usr/bin/env python3
"""Read-only public OSS browser extension (.zip/.xpi/.crx) corpus runner for bundletrace."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

EXT_REPOS = [
    "gorhill/uBlock",
    "uBlockOrigin/uBOL-home",
    "darkreader/darkreader",
    "EFForg/privacybadger",
    "keepassxreboot/keepassxc-browser",
    "violentmonkey/violentmonkey",
    "ajayyy/SponsorBlock",
    "ghostery/ghostery-extension",
    "libredirect/browser_extension",
    "bitwarden/clients",
]


def gh_json(url: str, token: str | None) -> dict | None:
    headers = {"User-Agent": "bundletrace-ext-corpus/0.3 (read-only)"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None


def pick_ext_asset(assets: list[dict], max_bytes: int = 40 * 1024 * 1024) -> dict | None:
    scored = []
    for a in assets:
        name = str(a.get("name") or "").lower()
        size = int(a.get("size") or 0)
        if size <= 0 or size > max_bytes:
            continue
        if any(bad in name for bad in ("source", "debug", "symbol", "thunderbird", "safari", "android", "windows", "macos", "linux")):
            continue
        if name.endswith(".crx"):
            scored.append((10, a))
        elif name.endswith(".zip"):
            if "chrome" in name or "chromium" in name or "mv3" in name or "dist" in name:
                scored.append((9, a))
            else:
                scored.append((7, a))
        elif name.endswith(".xpi"):
            scored.append((6, a))
    if not scored:
        return None
    scored.sort(key=lambda x: (-x[0], int(x[1].get("size") or 0)))
    return scored[0][1]


def download(url: str, dest: str, max_bytes: int = 40 * 1024 * 1024) -> bool:
    req = urllib.request.Request(url, headers={"User-Agent": "bundletrace-ext-corpus/0.3 (read-only)"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp, open(dest, "wb") as fh:
            total = 0
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    fh.close()
                    os.remove(dest)
                    return False
                fh.write(chunk)
        return True
    except (urllib.error.URLError, TimeoutError, OSError):
        if os.path.exists(dest):
            os.remove(dest)
        return False


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--cache-dir", default="/tmp/bt-corpus/browser-ext")
    ap.add_argument("--out-json", default="docs/browser_ext_corpus_2026-12.json")
    args = ap.parse_args()

    os.makedirs(args.cache_dir, exist_ok=True)
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        try:
            token = subprocess.check_output(["gh", "auth", "token"], text=True, stderr=subprocess.DEVNULL).strip()
        except Exception:
            token = None

    rows = []
    skipped = []
    for repo in EXT_REPOS:
        meta = gh_json(f"https://api.github.com/repos/{repo}/releases/latest", token)
        if not meta or "assets" not in meta:
            skipped.append({"repo": repo, "reason": "no_release_meta"})
            continue
        tag = str(meta.get("tag_name") or "unknown")
        asset = pick_ext_asset(meta.get("assets") or [])
        if not asset:
            skipped.append({"repo": repo, "tag": tag, "reason": "no_ext_asset"})
            continue
        aname = str(asset["name"])
        ext_suffix = ".crx" if aname.lower().endswith(".crx") else ".zip"
        dest = os.path.join(args.cache_dir, f"{repo.replace('/', '__')}-{tag}{ext_suffix}")
        if not os.path.exists(dest) and not download(str(asset["browser_download_url"]), dest):
            skipped.append({"repo": repo, "tag": tag, "asset": aname, "reason": "download_failed"})
            continue
        sz = os.path.getsize(dest)
        sha = sha256_file(dest)
        t0 = time.perf_counter()
        proc = subprocess.run(
            [args.bin, "scan", dest, "--format", "json", "--log-level", "error"],
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
        wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if proc.returncode != 0 or not proc.stdout.strip():
            skipped.append({"repo": repo, "tag": tag, "reason": "scan_failed"})
            continue
        rep = json.loads(proc.stdout)
        ext = rep.get("extension") or {}
        findings = rep.get("findings") or []
        rule_counts: dict[str, int] = {}
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            r = f.get("rule_id", "unknown")
            rule_counts[r] = rule_counts.get(r, 0) + 1
            s = f.get("severity", "info")
            if s in sev_counts:
                sev_counts[s] += 1
        row = {
            "repo": repo,
            "tag": tag,
            "asset": aname,
            "manifestVersion": ext.get("manifest_version"),
            "sizeBytes": sz,
            "sha256": sha,
            "wallMs": wall_ms,
            "jsParsed": (rep.get("stats") or {}).get("js_files_parsed", 0),
            "externalServices": len(rep.get("external_services") or []),
            "endpoints": len(rep.get("endpoints") or []),
            "permissionsCount": len(ext.get("permissions") or []),
            "hostPermissionsCount": len(ext.get("host_permissions") or []),
            "cryptoAssets": len(rep.get("crypto_assets") or []),
            "sevCounts": sev_counts,
            "ruleCounts": rule_counts,
        }
        rows.append(row)
        print(
            f"[ext] {repo}@{tag}  mv={row['manifestVersion']}  {sz/1024/1024:.1f}M  {wall_ms:.0f}ms  "
            f"js={row['jsParsed']} svc={row['externalServices']} perms={row['permissionsCount']}+{row['hostPermissionsCount']} "
            f"crit={sev_counts['critical']} hi={sev_counts['high']}",
            flush=True,
        )

    payload = {
        "generatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "extensionsScanned": len(rows),
        "skipped": skipped,
        "totals": {
            "sizeMiB": round(sum(r["sizeBytes"] for r in rows) / (1024 * 1024), 2),
            "jsParsed": sum(r["jsParsed"] for r in rows),
            "wallMsSum": round(sum(r["wallMs"] for r in rows), 2),
            "externalServices": sum(r["externalServices"] for r in rows),
            "endpoints": sum(r["endpoints"] for r in rows),
        },
        "extensions": rows,
    }
    with open(args.out_json, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
    print(f"[ext] DONE: {len(rows)} scanned, {len(skipped)} skipped -> {args.out_json}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
