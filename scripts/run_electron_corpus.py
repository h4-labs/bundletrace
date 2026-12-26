#!/usr/bin/env python3
"""Read-only public OSS Electron app.asar corpus runner for bundletrace.

Downloads official release archives (.tar.gz / .zip) for established OSS Electron apps,
extracts ONLY resources/app.asar (bounded, zero binary execution), removes the bulky archive,
and runs `bundletrace scan --format json` offline.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import tarfile
import time
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone

ELECTRON_REPOS = [
    "electron/fiddle",
    "gitify-app/gitify",
    "SpacingBat3/WebCord",
    "minbrowser/min",
    "sindresorhus/caprine",
    "triliumnext/Trilium",
    "mattermost/desktop",
    "jgraph/drawio-desktop",
    "RocketChat/Rocket.Chat.Electron",
    "bitwarden/clients",
    "Eugeny/tabby",
    "ferdium/ferdium-app",
    "toeverything/AFFiNE",
    # Wave 2: API clients, AI desktop clients, encrypted comms, dev/notes tools
    "usebruno/bruno",
    "CherryHQ/cherry-studio",
    "logseq/logseq",
    "laurent22/joplin",
    "mifi/lossless-cut",
    "standardnotes/app",
    "marktext/marktext",
    "vercel/hyper",
    "ytmdesktop/ytmdesktop",
    "upscayl/upscayl",
]


def gh_json(url: str, token: str | None) -> dict | None:
    headers = {"User-Agent": "bundletrace-electron-corpus/0.3 (read-only)"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None


def pick_asset(assets: list[dict], max_bytes: int = 380 * 1024 * 1024) -> dict | None:
    scored: list[tuple[int, dict]] = []
    for a in assets:
        name = str(a.get("name") or "").lower()
        size = int(a.get("size") or 0)
        if size <= 0 or size > max_bytes:
            continue
        if any(bad in name for bad in ("arm64", "armv7", "ia32", "i386", "debug", "symbol", "blockmap", "native-host", "installer")):
            continue
        if name.endswith((".tar.gz", ".tgz")):
            if any(k in name for k in ("linux", "x64", "x86_64", "amd64")):
                scored.append((10, a))
        elif name.endswith(".deb"):
            if "arm" not in name and ("amd64" in name or "x64" in name or "x86_64" in name or not any(x in name for x in ("i386", "ia32"))):
                scored.append((12, a))
        elif name.endswith((".tar.bz2", ".tar.xz")):
            if any(k in name for k in ("linux", "x64", "x86_64", "amd64")):
                scored.append((11, a))
        elif name.endswith(".zip"):
            if "linux" in name and any(k in name for k in ("x64", "x86_64", "amd64")):
                scored.append((9, a))
            elif ("win" in name or "windows" in name) and ("x64" in name or "x86_64" in name or "windows.zip" in name or "win.zip" in name):
                scored.append((7, a))
            elif any(k in name for k in ("darwin", "mac", "macos")):
                scored.append((6, a))
        elif name.endswith(".appimage"):
            if any(k in name for k in ("x86_64", "amd64", "x64")) or "arm" not in name:
                scored.append((8, a))
    if not scored:
        return None
    scored.sort(key=lambda x: (-x[0], int(x[1].get("size") or 0)))
    return scored[0][1]


def download(url: str, dest: str, max_bytes: int = 380 * 1024 * 1024) -> bool:
    req = urllib.request.Request(url, headers={"User-Agent": "bundletrace-electron-corpus/0.3 (read-only)"})
    try:
        with urllib.request.urlopen(req, timeout=120) as resp, open(dest, "wb") as fh:
            total = 0
            while True:
                chunk = resp.read(256 * 1024)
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


def extract_app_asar(archive_path: str, out_asar: str, max_asar_bytes: int = 250 * 1024 * 1024) -> bool:
    lower = archive_path.lower()
    if lower.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                norm = info.filename.replace("\\", "/").lower()
                if norm.endswith("/resources/app.asar") or norm == "resources/app.asar":
                    if info.file_size <= 0 or info.file_size > max_asar_bytes:
                        return False
                    with zf.open(info, "r") as src, open(out_asar, "wb") as dst:
                        dst.write(src.read(max_asar_bytes + 1))
                    return os.path.getsize(out_asar) <= max_asar_bytes
        return False
    if lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz")):
        mode = "r:gz" if lower.endswith((".tar.gz", ".tgz")) else ("r:bz2" if lower.endswith(".tar.bz2") else "r:xz")
        with tarfile.open(archive_path, mode) as tf:
            for m in tf.getmembers():
                if not m.isfile():
                    continue
                norm = m.name.replace("\\", "/").lower()
                if norm.endswith("/resources/app.asar") or norm == "resources/app.asar":
                    if m.size <= 0 or m.size > max_asar_bytes:
                        return False
                    src = tf.extractfile(m)
                    if src is None:
                        return False
                    with src, open(out_asar, "wb") as dst:
                        dst.write(src.read(max_asar_bytes + 1))
                    return os.path.getsize(out_asar) <= max_asar_bytes
        return False
    if lower.endswith(".deb"):
        import io
        fsys = subprocess.Popen(["dpkg-deb", "--fsys-tarfile", archive_path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            with tarfile.open(fileobj=fsys.stdout, mode="r|") as tf:
                for m in tf:
                    if not m.isfile():
                        continue
                    norm = m.name.replace("\\", "/").lower()
                    if norm.endswith("/resources/app.asar") or norm == "resources/app.asar":
                        if m.size <= 0 or m.size > max_asar_bytes:
                            return False
                        src = tf.extractfile(m)
                        if src is None:
                            return False
                        with src, open(out_asar, "wb") as dst:
                            dst.write(src.read(max_asar_bytes + 1))
                        return os.path.getsize(out_asar) <= max_asar_bytes
        finally:
            if fsys.stdout:
                fsys.stdout.close()
            fsys.terminate()
            fsys.wait(timeout=5)
        return False
    if lower.endswith(".appimage"):
        tmp_dir = out_asar + ".extract"
        os.makedirs(tmp_dir, exist_ok=True)
        try:
            subprocess.run(
                ["7z", "e", "-y", f"-o{tmp_dir}", archive_path, "resources/app.asar"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=90,
                check=False,
            )
            cand = os.path.join(tmp_dir, "app.asar")
            if os.path.exists(cand) and 0 < os.path.getsize(cand) <= max_asar_bytes:
                os.replace(cand, out_asar)
                return True
        finally:
            import shutil
            shutil.rmtree(tmp_dir, ignore_errors=True)
        return False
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
    ap.add_argument("--cache-dir", default="/tmp/bt-corpus/electron")
    ap.add_argument("--out-json", default="docs/electron_asar_corpus_2026-12.json")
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
    for repo in ELECTRON_REPOS:
        meta = gh_json(f"https://api.github.com/repos/{repo}/releases/latest", token)
        if not meta or "assets" not in meta:
            skipped.append({"repo": repo, "reason": "no_release_meta"})
            continue
        tag = str(meta.get("tag_name") or "unknown")
        asset = pick_asset(meta.get("assets") or [])
        if not asset:
            skipped.append({"repo": repo, "tag": tag, "reason": "no_matching_archive"})
            continue
        asset_name = str(asset["name"])
        safe_key = repo.replace("/", "__")
        safe_tag = tag.replace("/", "_").replace("@", "_")
        asar_path = os.path.join(args.cache_dir, f"{safe_key}-{safe_tag}.app.asar")
        if not os.path.exists(asar_path):
            tmp_arch = os.path.join(args.cache_dir, f"tmp-{safe_key}-{asset_name}")
            ok = download(str(asset["browser_download_url"]), tmp_arch)
            if not ok:
                skipped.append({"repo": repo, "tag": tag, "asset": asset_name, "reason": "download_failed"})
                continue
            try:
                got = extract_app_asar(tmp_arch, asar_path)
            except Exception as exc:
                got = False
                skipped.append({"repo": repo, "tag": tag, "asset": asset_name, "reason": f"extract_err:{exc}"})
            finally:
                if os.path.exists(tmp_arch):
                    os.remove(tmp_arch)
            if not got:
                if os.path.exists(asar_path):
                    os.remove(asar_path)
                if not any(s.get("repo") == repo for s in skipped):
                    skipped.append({"repo": repo, "tag": tag, "asset": asset_name, "reason": "no_app_asar"})
                continue

        sz = os.path.getsize(asar_path)
        sha = sha256_file(asar_path)
        t0 = time.perf_counter()
        proc = subprocess.run(
            [args.bin, "scan", asar_path, "--format", "json", "--log-level", "error"],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if proc.returncode != 0 or not proc.stdout.strip():
            skipped.append({"repo": repo, "tag": tag, "reason": "scan_failed"})
            continue
        rep = json.loads(proc.stdout)
        findings = rep.get("findings") or []
        rule_counts: dict[str, int] = {}
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            r = f.get("rule_id", "unknown")
            rule_counts[r] = rule_counts.get(r, 0) + 1
            s = f.get("severity", "info")
            if s in sev_counts:
                sev_counts[s] += 1
        svcs = rep.get("external_services") or []
        crypto = rep.get("crypto_assets") or []
        native = rep.get("native_binaries") or []
        row = {
            "repo": repo,
            "tag": tag,
            "asset": asset_name,
            "asarBytes": sz,
            "asarSha256": sha,
            "wallMs": wall_ms,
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
            "cryptoAssets": len(crypto),
            "weakCrypto": sum(1 for c in crypto if c.get("is_weak")),
            "findingsTotal": len(findings),
            "sevCounts": sev_counts,
            "ruleCounts": rule_counts,
            "warningsCount": len((rep.get("stats") or {}).get("warnings") or []),
        }
        rows.append(row)
        print(
            f"[asar] {repo}@{tag}  {sz/1024/1024:.1f}M  {wall_ms:.0f}ms  "
            f"js={row['jsParsed']} ipc={row['ipcChannels']} svc={row['externalServices']} "
            f"ep={row['endpoints']} bin={row['nativeBinaries']} crit={sev_counts['critical']} hi={sev_counts['high']}",
            flush=True,
        )

    payload = {
        "generatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "appsScanned": len(rows),
        "skipped": skipped,
        "totals": {
            "asarMiB": round(sum(r["asarBytes"] for r in rows) / (1024 * 1024), 2),
            "jsParsed": sum(r["jsParsed"] for r in rows),
            "wallMsSum": round(sum(r["wallMs"] for r in rows), 2),
            "ipcChannels": sum(r["ipcChannels"] for r in rows),
            "externalServices": sum(r["externalServices"] for r in rows),
            "endpoints": sum(r["endpoints"] for r in rows),
            "nativeBinaries": sum(r["nativeBinaries"] for r in rows),
            "unsignedNative": sum(r["unsignedNative"] for r in rows),
            "cryptoAssets": sum(r["cryptoAssets"] for r in rows),
            "weakCrypto": sum(r["weakCrypto"] for r in rows),
        },
        "apps": rows,
    }
    with open(args.out_json, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
    print(f"[asar] DONE: {len(rows)} scanned, {len(skipped)} skipped -> {args.out_json}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
