#!/usr/bin/env python3
"""Run bundletrace diff across the two latest published Open VSX versions of major extensions."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import urllib.error
import urllib.request
from datetime import datetime, timezone

DIFF_TARGETS = [
    ("eamodio", "gitlens"),
    ("esbenp", "prettier-vscode"),
    ("saoudrizwan", "claude-dev"),
    ("rooveterinaryinc", "roo-cline"),
    ("continue", "continue"),
    ("prisma", "prisma"),
    ("rangav", "vscode-thunder-client"),
    ("cweijan", "vscode-database-client2"),
]


def get_json(url: str) -> dict | None:
    req = urllib.request.Request(url, headers={"User-Agent": "bundletrace-diff/0.2 (read-only)"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None


def download(url: str, dest: str) -> bool:
    req = urllib.request.Request(url, headers={"User-Agent": "bundletrace-diff/0.2 (read-only)"})
    try:
        with urllib.request.urlopen(req, timeout=45) as resp, open(dest, "wb") as fh:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                fh.write(chunk)
        return True
    except (urllib.error.URLError, TimeoutError, OSError):
        if os.path.exists(dest):
            os.remove(dest)
        return False


def _semver_key(v: str) -> tuple:
    import re
    parts = re.split(r"[.+-]", v)
    out = []
    for p in parts:
        if p.isdigit():
            out.append((1, int(p), ""))
        else:
            out.append((0, 0, p))
    return tuple(out)


def pick_latest_two_versions(meta: dict) -> tuple[str, str] | None:
    all_vers = meta.get("allVersions") or {}
    if not isinstance(all_vers, dict):
        return None
    skip = {"latest", "pre-release"}
    # Keep stable/real version strings (exclude alias keys and empty strings)
    candidates = [v for v in all_vers.keys() if v and v not in skip]
    if len(candidates) < 2:
        return None
    latest = str(meta.get("version") or "")
    candidates_sorted = sorted(set(candidates), key=_semver_key, reverse=True)
    if latest in candidates_sorted:
        idx = candidates_sorted.index(latest)
        if idx + 1 < len(candidates_sorted):
            return latest, candidates_sorted[idx + 1]
    return candidates_sorted[0], candidates_sorted[1]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--cache-dir", default="/tmp/bt-corpus/diffs")
    ap.add_argument("--out-json", default="docs/cross_version_diff_2026-12.json")
    ap.add_argument("--out-md", default="docs/cross-version-diff-2026-12.md")
    args = ap.parse_args()

    os.makedirs(args.cache_dir, exist_ok=True)
    results = []

    for ns, name in DIFF_TARGETS:
        ext_id = f"{ns}.{name}"
        meta = get_json(f"https://open-vsx.org/api/{ns}/{name}")
        if not meta or "allVersions" not in meta:
            continue
        pair = pick_latest_two_versions(meta)
        if not pair:
            continue
        latest_ver, prev_ver = pair
        m_prev = get_json(f"https://open-vsx.org/api/{ns}/{name}/{prev_ver}")
        m_curr = get_json(f"https://open-vsx.org/api/{ns}/{name}/{latest_ver}")
        if not m_prev or not m_curr:
            continue
        u_prev = (m_prev.get("files") or {}).get("download")
        u_curr = (m_curr.get("files") or {}).get("download")
        if not u_prev or not u_curr:
            continue
        p_prev = os.path.join(args.cache_dir, f"{ext_id}-{prev_ver}.vsix")
        p_curr = os.path.join(args.cache_dir, f"{ext_id}-{latest_ver}.vsix")
        if not os.path.exists(p_prev) and not download(u_prev, p_prev):
            continue
        if not os.path.exists(p_curr) and not download(u_curr, p_curr):
            continue
        proc = subprocess.run(
            [args.bin, "diff", p_prev, p_curr, "--format", "json", "--log-level", "error"],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            continue
        d = json.loads(proc.stdout)
        rec = {
            "extension": ext_id,
            "beforeVersion": prev_ver,
            "afterVersion": latest_ver,
            "endpointsAdded": len(d.get("endpoints_added") or []),
            "endpointsRemoved": len(d.get("endpoints_removed") or []),
            "servicesAdded": d.get("services_added") or [],
            "servicesRemoved": d.get("services_removed") or [],
            "componentsAdded": len(d.get("components_added") or []),
            "componentsUpdated": len(d.get("components_updated") or []),
            "permissionsAdded": d.get("permissions_added") or [],
            "cryptoRegressions": d.get("crypto_regressions") or [],
            "findingsNew": len(d.get("findings_new") or []),
            "findingsResolved": len(d.get("findings_resolved") or []),
        }
        results.append(rec)
        print(
            f"[diff] {ext_id} {prev_ver} -> {latest_ver}: "
            f"hosts +{len(rec['servicesAdded'])}/-{len(rec['servicesRemoved'])}, "
            f"ep +{rec['endpointsAdded']}/-{rec['endpointsRemoved']}, "
            f"comp +{rec['componentsAdded']}/~{rec['componentsUpdated']}, "
            f"findings +{rec['findingsNew']}/-{rec['findingsResolved']}",
            flush=True,
        )

    payload = {
        "generatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "pairsCompared": len(results),
        "diffs": results,
    }
    with open(args.out_json, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)

    lines = [
        "# Cross-Version Open VSX Extension Surface Drift (`2026-12-25`)",
        "",
        "Produced offline with `bundletrace diff <prev.vsix> <latest.vsix> --format json` across consecutive published versions on Open VSX.",
        "",
        "| Extension | Transition | Hosts `+ / -` | Endpoints `+ / -` | Comp `+ / ~` | Perms `+` | Weak Crypto `+` | Findings `+ / -` |",
        "|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for r in results:
        lines.append(
            f"| `{r['extension']}` | `{r['beforeVersion']} -> {r['afterVersion']}` | "
            f"`+{len(r['servicesAdded'])} / -{len(r['servicesRemoved'])}` | "
            f"`+{r['endpointsAdded']} / -{r['endpointsRemoved']}` | "
            f"`+{r['componentsAdded']} / ~{r['componentsUpdated']}` | "
            f"`{len(r['permissionsAdded'])}` | `{len(r['cryptoRegressions'])}` | "
            f"`+{r['findingsNew']} / -{r['findingsResolved']}` |"
        )
    added_hosts_notes = [r for r in results if r["servicesAdded"]]
    if added_hosts_notes:
        lines.extend(["", "## Newly Observed External Hosts"])
        for r in added_hosts_notes:
            sample = ", ".join(f"`{h}`" for h in r["servicesAdded"][:10])
            lines.append(f"- **`{r['extension']}` (`{r['afterVersion']}`):** {sample}")
    with open(args.out_md, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"[diff] DONE: {len(results)} pairs -> {args.out_json}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
