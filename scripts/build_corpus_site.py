#!/usr/bin/env python3
"""Build zero-CDN GitHub Pages explorer for the bundletrace empirical OSS corpus."""

from __future__ import annotations

import argparse
import json
import os
import shutil


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus-json", default="docs/corpus_2026-12.json")
    ap.add_argument("--corpus-csv", default="docs/corpus_2026-12.csv.gz")
    ap.add_argument("--site-dir", default="docs/site")
    args = ap.parse_args()

    data = json.load(open(args.corpus_json, "r", encoding="utf-8"))
    embedded = (
        json.dumps(data)
        .replace("</", "<\\/")
        .replace("<!--", "<\\!--")
    )

    html = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>bundletrace — Public OSS Packaged-Artifact Corpus</title>
<style>
:root{
  --bg:#0d1117;--panel:#161b22;--border:#30363d;--fg:#e6edf3;--muted:#8b949e;
  --accent:#58a6ff;--good:#2ea043;--warn:#d29922;--bad:#f85149;--code:#1f242c;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:13.5px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
main{max-width:1240px;margin:0 auto;padding:24px 18px 48px}
header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-end;gap:12px;border-bottom:1px solid var(--border);padding-bottom:14px;margin-bottom:18px}
h1{font-size:22px;margin:0 0 6px}
.sub{color:var(--muted);font-size:12.5px}
.links a{color:var(--accent);text-decoration:none;margin-left:14px;font-size:12.5px}
.links a:hover{text-decoration:underline}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin-bottom:18px}
.kpi{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:11px 13px;min-width:0}
.kpi .val{font-size:22px;font-weight:700;line-height:1.15}
.kpi .lbl{font-size:11.5px;color:var(--muted);margin-top:3px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:14px;margin-bottom:18px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:14px;min-width:0}
.card h2{font-size:14.5px;margin:0 0 10px}
.bar-row{font-size:12px;margin-bottom:9px}
.bar-head{display:flex;justify-content:space-between;gap:10px;margin-bottom:3px}
.bar-head .name{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bar-track{height:8px;background:var(--code);border-radius:4px;overflow:hidden}
.bar-fill{height:100%;border-radius:4px}
.toolbar{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;align-items:center}
input[type=search]{background:var(--bg);border:1px solid var(--border);color:var(--fg);padding:6px 10px;border-radius:6px;min-width:220px;font-size:12.5px}
button.chip{background:var(--panel);border:1px solid var(--border);color:var(--fg);padding:5px 11px;border-radius:6px;cursor:pointer;font-size:12px}
button.chip.active{background:var(--accent);color:#0d1117;border-color:var(--accent);font-weight:600}
table{width:100%;border-collapse:collapse;table-layout:fixed;font-size:12px}
th,td{padding:7px 8px;border-bottom:1px solid var(--border);text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{background:var(--code);color:var(--muted);font-weight:600}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px}
.note{color:var(--muted);font-size:12px;margin-top:14px;line-height:1.6}
</style>
</head>
<body>
<main>
<header>
  <div>
    <h1>bundletrace — Public OSS Packaged-Artifact Corpus</h1>
    <div class="sub" id="subtitle"></div>
  </div>
  <div class="links">
    <a href="corpus_2026-12.json">Summary JSON</a>
    <a href="corpus_2026-12.csv.gz">CSV.gz</a>
    <a href="https://github.com/h4-labs/bundletrace">GitHub</a>
  </div>
</header>
<div class="kpis" id="kpis"></div>
<div class="grid">
  <div class="card">
    <h2>Artifacts Flagged by Rule (Presence Count)</h2>
    <div id="rule-bars"></div>
  </div>
  <div class="card">
    <h2>Largest External-Service / Endpoint Footprints</h2>
    <div id="surface-bars"></div>
  </div>
</div>
<div class="card">
  <h2>Scanned Artifacts</h2>
  <div class="toolbar">
    <input type="search" id="search" placeholder="Filter by package name or ecosystem...">
    <button class="chip active" data-eco="all">All</button>
    <button class="chip" data-eco="openvsx-vsix">Open VSX (.vsix)</button>
    <button class="chip" data-eco="npm-web-bundle">npm Web Bundles</button>
  </div>
  <table id="tbl"></table>
</div>
<p class="note">
  <strong>Methodology &amp; Ethics:</strong> Strictly offline static analysis executed with <code>bundletrace --release</code> (<code>oxc-0.164.0</code>, zero LLM, zero network calls during scanning).
  Only aggregate metadata, rule IDs, timings, and SHA-256 artifact digests are published — zero raw source code, zero credential values, and zero uncoordinated vulnerability disclosures.
  Heuristic signals (such as activation events, keyword credential-path strings, or plaintext reference URLs inside docs/tests/fallbacks) are not confirmed vulnerabilities.
</p>
</main>
<script>
const D = __DATA__;
let eco = "all";
function esc(s){return String(s??"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");}
function fmt(n){return Number(n||0).toLocaleString("en-US");}
function renderBars(id, items, color, maxRef){
  const el = document.getElementById(id);
  const maxVal = Math.max(maxRef || 0, ...items.map(x=>x.v), 1);
  el.innerHTML = items.length ? items.map(x => {
    const w = Math.max(2, 100 * x.v / maxVal).toFixed(1);
    return `<div class="bar-row"><div class="bar-head"><span class="name" title="${esc(x.k)}">${esc(x.k)}</span><span>${esc(x.label)}</span></div><div class="bar-track"><div class="bar-fill" style="width:${w}%;background:${color}"></div></div></div>`;
  }).join("") : "<div class='sub'>No items.</div>";
}
function renderTable(){
  const q = (document.getElementById("search").value || "").toLowerCase();
  const rows = (D.artifacts||[]).filter(r => {
    if (eco !== "all" && r.ecosystem !== eco) return false;
    if (!q) return true;
    return (r.name + " " + r.ecosystem + " " + r.version).toLowerCase().includes(q);
  });
  document.getElementById("tbl").innerHTML =
    "<colgroup><col style='width:24%'><col style='width:12%'><col style='width:9%'><col style='width:8%'><col style='width:8%'><col style='width:8%'><col style='width:8%'><col style='width:8%'><col style='width:8%'><col style='width:7%'></colgroup>" +
    "<thead><tr><th>Artifact</th><th>Type</th><th class='num'>Size</th><th class='num'>Wall ms</th><th class='num'>JS</th><th class='num'>Comp</th><th class='num'>Endpoints</th><th class='num'>Hosts</th><th class='num'>Crypto</th><th class='num'>Flags</th></tr></thead><tbody>" +
    rows.map(r => {
      const sz = r.sizeBytes >= 1048576 ? (r.sizeBytes/1048576).toFixed(1)+"M" : Math.round(r.sizeBytes/1024)+"K";
      return `<tr><td><code>${esc(r.name)}</code><div class='sub'>v${esc(r.version)}</div></td><td>${esc(r.ecosystem === "openvsx-vsix" ? ".vsix" : "web .js")}</td><td class='num'>${sz}</td><td class='num'>${fmt(Math.round(r.wallMs))}</td><td class='num'>${fmt(r.jsParsed)}</td><td class='num'>${fmt(r.components)}</td><td class='num'>${fmt(r.endpoints)}</td><td class='num'>${fmt(r.externalServices)}</td><td class='num'>${fmt(r.cryptoAssets)}</td><td class='num'>${fmt(r.findingsTotal)}</td></tr>`;
    }).join("") + "</tbody>";
}
function init(){
  const t = D.totals || {};
  document.getElementById("subtitle").textContent =
    `${D.artifactsScanned} artifacts (${D.vsixCount} Open VSX .vsix + ${D.webBundleCount} npm web bundles) · ${t.artifactMiB} MiB · ${fmt(t.jsFilesParsed)} JS files parsed in ${(t.wallMsSum/1000).toFixed(1)}s wall-clock · ${D.engine} · ${D.generatedAt}`;
  document.getElementById("kpis").innerHTML = [
    ["Artifacts Scanned", fmt(D.artifactsScanned), "var(--accent)"],
    ["JS Files Parsed", fmt(t.jsFilesParsed), "var(--fg)"],
    ["Total Wall Time", (t.wallMsSum/1000).toFixed(1)+"s", "var(--good)"],
    ["Components Recovered", fmt(t.components), "var(--fg)"],
    ["External Hosts", fmt(t.externalServices), "var(--warn)"],
    ["Crypto Assets (Weak)", fmt(t.cryptoAssets)+" ("+fmt(t.weakCrypto)+")", "var(--warn)"],
    ["VSIX Wildcard/Startup", t.wildcardActivationVsix+" / "+t.startupActivationVsix, "var(--bad)"],
    ["Unicode Flagged", fmt(t.unicodeFlaggedArtifacts), "var(--bad)"],
  ].map(([l,v,c]) => `<div class="kpi"><div class="val" style="color:${c}">${esc(v)}</div><div class="lbl">${esc(l)}</div></div>`).join("");

  const ruleItems = Object.entries(D.ruleArtifactPresence||{}).slice(0, 12).map(([k,v]) => ({
    k, v, label: `${v}/${D.artifactsScanned} (${(100*v/Math.max(D.artifactsScanned,1)).toFixed(0)}%)`
  }));
  renderBars("rule-bars", ruleItems, "var(--warn)", D.artifactsScanned);

  const surfItems = [...(D.artifacts||[])].sort((a,b) => (b.externalServices+b.endpoints)-(a.externalServices+a.endpoints)).slice(0, 12).map(r => ({
    k: r.name, v: r.externalServices + r.endpoints, label: `${r.externalServices} hosts / ${r.endpoints} ep`
  }));
  renderBars("surface-bars", surfItems, "var(--accent)", 0);

  renderTable();
  document.getElementById("search").addEventListener("input", renderTable);
  document.querySelectorAll(".chip").forEach(b => b.addEventListener("click", () => {
    document.querySelectorAll(".chip").forEach(x => x.classList.remove("active"));
    b.classList.add("active"); eco = b.dataset.eco; renderTable();
  }));
}
init();
</script>
</body>
</html>
""".replace("__DATA__", embedded)

    os.makedirs(args.site_dir, exist_ok=True)
    out_html = os.path.join(args.site_dir, "index.html")
    with open(out_html, "w", encoding="utf-8") as fh:
        fh.write(html)
    for src in (args.corpus_json, args.corpus_csv):
        if os.path.exists(src):
            shutil.copy2(src, os.path.join(args.site_dir, os.path.basename(src)))
    print(f"wrote {out_html}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
