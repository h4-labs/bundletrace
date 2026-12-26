#!/usr/bin/env python3
"""Build zero-CDN GitHub Pages explorer for the bundletrace empirical OSS corpus & cross-version drift."""

from __future__ import annotations

import argparse
import json
import os
import shutil


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus-json", default="docs/corpus_2026-12.json")
    ap.add_argument("--corpus-csv", default="docs/corpus_2026-12.csv.gz")
    ap.add_argument("--diff-json", default="")
    ap.add_argument("--bench-json", default="")
    ap.add_argument("--electron-json", default="")
    ap.add_argument("--browser-ext-json", default="")
    ap.add_argument("--matrix-json", default="")
    ap.add_argument("--ipc-json", default="")
    ap.add_argument("--bench-electron-json", default="")
    ap.add_argument("--site-dir", default="docs/site")
    args = ap.parse_args()

    data = json.load(open(args.corpus_json, "r", encoding="utf-8"))
    diff_data = json.load(open(args.diff_json, "r", encoding="utf-8")) if args.diff_json and os.path.exists(args.diff_json) else None
    bench_data = json.load(open(args.bench_json, "r", encoding="utf-8")) if args.bench_json and os.path.exists(args.bench_json) else None
    bench_el_data = json.load(open(args.bench_electron_json, "r", encoding="utf-8")) if args.bench_electron_json and os.path.exists(args.bench_electron_json) else None
    electron_data = json.load(open(args.electron_json, "r", encoding="utf-8")) if args.electron_json and os.path.exists(args.electron_json) else None
    browser_data = json.load(open(args.browser_ext_json, "r", encoding="utf-8")) if args.browser_ext_json and os.path.exists(args.browser_ext_json) else None
    matrix_data = json.load(open(args.matrix_json, "r", encoding="utf-8")) if args.matrix_json and os.path.exists(args.matrix_json) else None
    ipc_data = json.load(open(args.ipc_json, "r", encoding="utf-8")) if args.ipc_json and os.path.exists(args.ipc_json) else None
    embedded = (
        json.dumps({
            "corpus": data,
            "diff": diff_data,
            "bench": bench_data,
            "benchElectron": bench_el_data,
            "electron": electron_data,
            "browserExt": browser_data,
            "matrix": matrix_data,
            "ipc": ipc_data,
        })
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
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(165px,1fr));gap:10px;margin-bottom:18px}
.kpi{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:11px 13px;min-width:0}
.kpi .val{font-size:22px;font-weight:700;line-height:1.15}
.kpi .lbl{font-size:11.5px;color:var(--muted);margin-top:3px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:14px;margin-bottom:18px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:14px;min-width:0;margin-bottom:16px}
.card h2{font-size:14.5px;margin:0 0 10px}
.bar-row{font-size:12px;margin-bottom:9px}
.bar-head{display:flex;justify-content:space-between;gap:10px;margin-bottom:3px}
.bar-head .name{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bar-track{height:8px;background:var(--code);border-radius:4px;overflow:hidden}
.bar-fill{height:100%;border-radius:4px}
.tabs{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px}
.toolbar{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;align-items:center}
input[type=search]{background:var(--bg);border:1px solid var(--border);color:var(--fg);padding:6px 10px;border-radius:6px;min-width:220px;font-size:12.5px}
button.chip{background:var(--panel);border:1px solid var(--border);color:var(--fg);padding:5px 11px;border-radius:6px;cursor:pointer;font-size:12px}
button.chip.active{background:var(--accent);color:#0d1117;border-color:var(--accent);font-weight:600}
table{width:100%;border-collapse:collapse;table-layout:fixed;font-size:12px}
th,td{padding:7px 8px;border-bottom:1px solid var(--border);text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{background:var(--code);color:var(--muted);font-weight:600}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px}
.hidden{display:none}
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
<div class="tabs">
  <button class="chip active" data-tab="corpus">VSIX + Web (83)</button>
  <button class="chip" data-tab="electron" id="tab-electron-btn">Electron ASAR</button>
  <button class="chip" data-tab="ipc" id="tab-ipc-btn">IPC Bridges</button>
  <button class="chip" data-tab="matrix" id="tab-matrix-btn">2-Layer Matrix</button>
  <button class="chip" data-tab="browser" id="tab-browser-btn">Browser Ext</button>
  <button class="chip" data-tab="diff" id="tab-diff-btn">Cross-Version Drift</button>
  <button class="chip" data-tab="bench" id="tab-bench-btn">Benchmarks</button>
</div>
<div id="view-corpus">
  <div class="grid">
    <div class="card" style="margin-bottom:0">
      <h2>Artifacts Flagged by Rule (Presence Count)</h2>
      <div id="rule-bars"></div>
    </div>
    <div class="card" style="margin-bottom:0">
      <h2>Largest External-Service / Endpoint Footprints</h2>
      <div id="surface-bars"></div>
    </div>
  </div>
  <div class="card" style="margin-top:14px">
    <h2>Scanned Artifacts</h2>
    <div class="toolbar">
      <input type="search" id="search" placeholder="Filter by package name or ecosystem...">
      <button class="chip active" data-eco="all">All</button>
      <button class="chip" data-eco="openvsx-vsix">Open VSX (.vsix)</button>
      <button class="chip" data-eco="npm-web-bundle">npm Web Bundles</button>
    </div>
    <table id="tbl"></table>
  </div>
</div>
<div id="view-electron" class="hidden">
  <div class="card">
    <h2 id="electron-title">Public OSS Electron app.asar Corpus</h2>
    <table id="electron-tbl"></table>
  </div>
</div>
<div id="view-ipc" class="hidden">
  <div class="card">
    <h2 id="ipc-title">Cross-File Electron IPC Bridge Pairing (BT-IPC-003)</h2>
    <table id="ipc-tbl"></table>
  </div>
</div>
<div id="view-matrix" class="hidden">
  <div class="card">
    <h2 id="matrix-title">Two-Layer Electron Matrix (asar-census x bundletrace)</h2>
    <table id="matrix-tbl"></table>
  </div>
</div>
<div id="view-browser" class="hidden">
  <div class="card">
    <h2 id="browser-title">Public OSS Browser Extension Corpus (MV2 / MV3)</h2>
    <table id="browser-tbl"></table>
  </div>
</div>
<div id="view-diff" class="hidden">
  <div class="card">
    <h2>Consecutive Release Drift (Open VSX Extensions)</h2>
    <table id="diff-tbl"></table>
  </div>
</div>
<div id="view-bench" class="hidden">
  <div class="card">
    <h2 id="bench-title">Reproducible Throughput Benchmark (5 Runs Median)</h2>
    <table id="bench-tbl"></table>
  </div>
  <div class="card" id="bench-el-card" style="margin-top:14px">
    <h2 id="bench-el-title">Electron app.asar Benchmark (3 Runs Median)</h2>
    <table id="bench-el-tbl"></table>
  </div>
</div>
<p class="note">
  <strong>Methodology &amp; Ethics:</strong> Strictly offline static analysis executed with <code>bundletrace --release</code> (<code>oxc-0.164.0</code>, zero LLM, zero network calls during scanning).
  Only aggregate metadata, rule IDs, timings, and SHA-256 artifact digests are published — zero raw source code, zero credential values, and zero uncoordinated vulnerability disclosures.
  Heuristic signals (activation events, credential-path strings, or Unicode lookup tables) are not confirmed vulnerabilities.
</p>
</main>
<script>
const ROOT = __DATA__;
const D = ROOT.corpus || {};
const DF = ROOT.diff;
const BM = ROOT.bench;
const BME = ROOT.benchElectron;
const EL = ROOT.electron;
const BX = ROOT.browserExt;
const MX = ROOT.matrix;
const IPC = ROOT.ipc;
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
    "<colgroup><col style='width:24%'><col style='width:9%'><col style='width:8%'><col style='width:8%'><col style='width:7%'><col style='width:7%'><col style='width:8%'><col style='width:7%'><col style='width:8%'><col style='width:7%'><col style='width:7%'></colgroup>" +
    "<thead><tr><th>Artifact</th><th>Type</th><th class='num'>Size</th><th class='num'>Wall ms</th><th class='num'>JS</th><th class='num'>Bin</th><th class='num'>Comp</th><th class='num'>Hosts</th><th class='num'>AI/MCP</th><th class='num'>Crypto</th><th class='num'>Flags</th></tr></thead><tbody>" +
    rows.map(r => {
      const sz = r.sizeBytes >= 1048576 ? (r.sizeBytes/1048576).toFixed(1)+"M" : Math.round(r.sizeBytes/1024)+"K";
      const ai = (r.aiProviderHosts||0) + (r.mcpHosts||0);
      return `<tr><td><code>${esc(r.name)}</code><div class='sub'>v${esc(r.version)}</div></td><td>${esc(r.ecosystem === "openvsx-vsix" ? ".vsix" : "web .js")}</td><td class='num'>${sz}</td><td class='num'>${fmt(Math.round(r.wallMs))}</td><td class='num'>${fmt(r.jsParsed)}</td><td class='num'>${fmt(r.nativeBinaries||0)}${r.unsignedNative?` (${r.unsignedNative}u)`:""}</td><td class='num'>${fmt(r.components)}</td><td class='num'>${fmt(r.externalServices)}</td><td class='num'>${fmt(ai)}</td><td class='num'>${fmt(r.cryptoAssets)}</td><td class='num'>${fmt(r.findingsTotal)}</td></tr>`;
    }).join("") + "</tbody>";
}
function init(){
  const t = D.totals || {};
  const totalArtifacts = (D.artifactsScanned||0) + ((EL&&EL.appsScanned)||0) + ((BX&&BX.extensionsScanned)||0);
  const totalMiB = (t.artifactMiB||0) + ((EL&&EL.totals&&EL.totals.asarMiB)||0) + ((BX&&BX.totals&&BX.totals.sizeMiB)||0);
  const totalJs = (t.jsFilesParsed||0) + ((EL&&EL.totals&&EL.totals.jsParsed)||0) + ((BX&&BX.totals&&BX.totals.jsParsed)||0);
  const totalMs = (t.wallMsSum||0) + ((EL&&EL.totals&&EL.totals.wallMsSum)||0) + ((BX&&BX.totals&&BX.totals.wallMsSum)||0);
  document.getElementById("subtitle").textContent =
    `${totalArtifacts} artifacts across 4 ecosystems (${D.vsixCount} .vsix + ${D.webBundleCount} web .js + ${(EL&&EL.appsScanned)||0} Electron .asar + ${(BX&&BX.extensionsScanned)||0} browser ext) · ${totalMiB.toFixed(1)} MiB · ${fmt(totalJs)} JS files in ${(totalMs/1000).toFixed(2)}s · bundletrace v0.7.0 (${D.engine})`;
  document.getElementById("kpis").innerHTML = [
    ["Artifacts Scanned", fmt(D.artifactsScanned), "var(--accent)"],
    ["JS Files Parsed", fmt(t.jsFilesParsed), "var(--fg)"],
    ["Total Wall Time", (t.wallMsSum/1000).toFixed(1)+"s", "var(--good)"],
    ["Components Recovered", fmt(t.components), "var(--fg)"],
    ["Native Bins (Unsigned)", fmt(t.nativeBinaries||0)+" ("+fmt(t.unsignedNative||0)+")", "var(--warn)"],
    ["External Hosts", fmt(t.externalServices), "var(--warn)"],
    ["Crypto (Weak)", fmt(t.cryptoAssets)+" ("+fmt(t.weakCrypto)+")", "var(--warn)"],
    ["VSIX Wildcard/Startup", t.wildcardActivationVsix+" / "+t.startupActivationVsix, "var(--bad)"],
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

  if (EL && (EL.apps||[]).length) {
    const et = EL.totals || {};
    document.getElementById("electron-title").textContent =
      `Public OSS Electron app.asar Corpus (${EL.appsScanned} apps · ${et.asarMiB} MiB · ${fmt(et.jsParsed)} JS in ${(et.wallMsSum/1000).toFixed(2)}s · ${fmt(et.ipcChannels)} IPC channels)`;
    document.getElementById("electron-tbl").innerHTML =
      "<colgroup><col style='width:24%'><col style='width:21%'><col style='width:7%'><col style='width:6%'><col style='width:6%'><col style='width:6%'><col style='width:6%'><col style='width:6%'><col style='width:7%'><col style='width:11%'></colgroup>" +
      "<thead><tr><th>Repository</th><th>Tag</th><th class='num'>ASAR</th><th class='num'>ms</th><th class='num'>JS</th><th class='num'>IPC</th><th class='num'>Hosts</th><th class='num'>Bin</th><th class='num'>Maps</th><th class='num'>Crit / High</th></tr></thead><tbody>" +
      EL.apps.map(a => `<tr><td><code>${esc(a.repo)}</code></td><td><code>${esc(a.tag)}</code></td><td class='num'>${(a.asarBytes/1048576).toFixed(1)}M</td><td class='num'>${fmt(Math.round(a.wallMs))}</td><td class='num'>${fmt(a.jsParsed)}</td><td class='num'>${fmt(a.ipcChannels)}</td><td class='num'>${fmt(a.externalServices)}</td><td class='num'>${fmt(a.nativeBinaries)}</td><td class='num'>${fmt((a.ruleCounts||{})["BT-MAP-001"]||0)}</td><td class='num'>${a.sevCounts.critical} / ${a.sevCounts.high}</td></tr>`).join("") +
      "</tbody>";
  } else {
    document.getElementById("tab-electron-btn").classList.add("hidden");
  }

  if (IPC && (IPC.apps||[]).length) {
    const tB = IPC.apps.reduce((s,a)=>s+a.bridges,0);
    const tP = IPC.apps.reduce((s,a)=>s+a.paired,0);
    const tO = IPC.apps.reduce((s,a)=>s+a.orphan,0);
    const tD = IPC.apps.reduce((s,a)=>s+a.dangling,0);
    const tF = IPC.apps.reduce((s,a)=>s+(a.btIpc003||[]).length,0);
    document.getElementById("ipc-title").textContent =
      `Cross-File Electron IPC Bridges (${tB} bridges · ${tP} paired · ${tO} orphan · ${tD} dangling · ${tF} BT-IPC-003)`;
    document.getElementById("ipc-tbl").innerHTML =
      "<colgroup><col style='width:25%'><col style='width:18%'><col style='width:8%'><col style='width:8%'><col style='width:8%'><col style='width:9%'><col style='width:8%'><col style='width:16%'></colgroup>" +
      "<thead><tr><th>Repository</th><th>Tag</th><th class='num'>Bridges</th><th class='num'>Paired</th><th class='num'>Orphan</th><th class='num'>Dangling</th><th class='num'>Taint</th><th>BT-IPC-003</th></tr></thead><tbody>" +
      IPC.apps.map(a => `<tr><td><code>${esc(a.repo)}</code></td><td><code>${esc(a.tag)}</code></td><td class='num'>${a.bridges}</td><td class='num'>${a.paired}</td><td class='num'>${a.orphan}</td><td class='num'>${a.dangling}</td><td class='num'>${a.taintConfirmed}</td><td>${(a.btIpc003||[]).length ? esc(a.btIpc003.map(x=>x.snippet.split(" ")[0].replace("ipc:","")).join(", ")) : "-"}</td></tr>`).join("") +
      "</tbody>";
  } else {
    document.getElementById("tab-ipc-btn").classList.add("hidden");
  }

  if (MX && (MX.rows||[]).length) {
    document.getElementById("matrix-title").textContent =
      `Two-Layer Electron Matrix: asar-census Fuse v1 x bundletrace app.asar (${MX.appsMatched}/${MX.totalApps} matched)`;
    document.getElementById("matrix-tbl").innerHTML =
      "<colgroup><col style='width:26%'><col style='width:9%'><col style='width:10%'><col style='width:10%'><col style='width:10%'><col style='width:7%'><col style='width:7%'><col style='width:6%'><col style='width:6%'><col style='width:9%'></colgroup>" +
      "<thead><tr><th>Repository</th><th>Electron</th><th>RunAsNode</th><th>AsarInt</th><th>OnlyAsar</th><th class='num'>IPC</th><th class='num'>Hosts</th><th class='num'>Bin</th><th class='num'>Maps</th><th class='num'>Crit / High</th></tr></thead><tbody>" +
      MX.rows.map(r => `<tr><td><code>${esc(r.repo)}</code></td><td><code>${esc(r.electronVersion||"n/a")}</code></td><td>${esc(r.runAsNode||"n/a")}</td><td>${esc(r.asarIntegrityFuse||"n/a")}</td><td>${esc(r.onlyLoadFromAsar||"n/a")}</td><td class='num'>${fmt(r.ipcChannels)}</td><td class='num'>${fmt(r.externalServices)}</td><td class='num'>${fmt(r.nativeOrWasmBins)}</td><td class='num'>${fmt(r.sourcemaps)}</td><td class='num'>${r.btCritical} / ${r.btHigh}</td></tr>`).join("") +
      "</tbody>";
  } else {
    document.getElementById("tab-matrix-btn").classList.add("hidden");
  }

  if (BX && (BX.extensions||[]).length) {
    const bt = BX.totals || {};
    document.getElementById("browser-title").textContent =
      `Public OSS Browser Extensions (${BX.extensionsScanned} MV2/MV3 · ${bt.sizeMiB} MiB · ${fmt(bt.jsParsed)} JS in ${(bt.wallMsSum/1000).toFixed(2)}s)`;
    document.getElementById("browser-tbl").innerHTML =
      "<colgroup><col style='width:30%'><col style='width:16%'><col style='width:6%'><col style='width:8%'><col style='width:8%'><col style='width:8%'><col style='width:7%'><col style='width:8%'><col style='width:9%'></colgroup>" +
      "<thead><tr><th>Repository</th><th>Tag</th><th class='num'>MV</th><th class='num'>Size</th><th class='num'>ms</th><th class='num'>JS</th><th class='num'>Hosts</th><th class='num'>Perms</th><th class='num'>Crit / High</th></tr></thead><tbody>" +
      BX.extensions.map(e => `<tr><td><code>${esc(e.repo)}</code></td><td><code>${esc(e.tag)}</code></td><td class='num'>${esc(e.manifestVersion||"?")}</td><td class='num'>${(e.sizeBytes/1048576).toFixed(1)}M</td><td class='num'>${fmt(Math.round(e.wallMs))}</td><td class='num'>${fmt(e.jsParsed)}</td><td class='num'>${fmt(e.externalServices)}</td><td class='num'>${e.permissionsCount}+${e.hostPermissionsCount}</td><td class='num'>${e.sevCounts.critical} / ${e.sevCounts.high}</td></tr>`).join("") +
      "</tbody>";
  } else {
    document.getElementById("tab-browser-btn").classList.add("hidden");
  }

  if (DF && (DF.diffs||[]).length) {
    document.getElementById("diff-tbl").innerHTML =
      "<colgroup><col style='width:26%'><col style='width:22%'><col style='width:11%'><col style='width:11%'><col style='width:10%'><col style='width:9%'><col style='width:11%'></colgroup>" +
      "<thead><tr><th>Extension</th><th>Transition</th><th class='num'>Hosts +/-</th><th class='num'>Endpoints +/-</th><th class='num'>Comp +/~</th><th class='num'>Perms +</th><th class='num'>Findings +/-</th></tr></thead><tbody>" +
      DF.diffs.map(r => `<tr><td><code>${esc(r.extension)}</code></td><td><code>${esc(r.beforeVersion)} -> ${esc(r.afterVersion)}</code></td><td class='num'>+${r.servicesAdded.length} / -${r.servicesRemoved.length}</td><td class='num'>+${r.endpointsAdded} / -${r.endpointsRemoved}</td><td class='num'>+${r.componentsAdded} / ~${r.componentsUpdated}</td><td class='num'>${r.permissionsAdded.length}</td><td class='num'>+${r.findingsNew} / -${r.findingsResolved}</td></tr>`).join("") +
      "</tbody>";
  } else {
    document.getElementById("tab-diff-btn").classList.add("hidden");
  }

  if (BM && (BM.results||[]).length) {
    if (BM.cpu) {
      document.getElementById("bench-title").textContent = `Reproducible Throughput Benchmark (${BM.results[0].runs} Runs Median · ${BM.cpu})`;
    }
    document.getElementById("bench-tbl").innerHTML =
      "<colgroup><col style='width:34%'><col style='width:13%'><col style='width:18%'><col style='width:13%'><col style='width:22%'></colgroup>" +
      "<thead><tr><th>Artifact</th><th class='num'>Size (MiB)</th><th class='num'>bundletrace median (ms)</th><th class='num'>MiB/s</th><th class='num'>Python 2-regex baseline (ms)</th></tr></thead><tbody>" +
      BM.results.map(r => `<tr><td><code>${esc(r.artifact)}</code></td><td class='num'>${r.sizeMiB}</td><td class='num'>${r.bundletraceMedianMs}</td><td class='num'>${r.bundletraceThroughputMiBs}</td><td class='num'>${r.pythonRegexMedianMs}</td></tr>`).join("") +
      "</tbody>";
  } else {
    document.getElementById("tab-bench-btn").classList.add("hidden");
  }

  if (BME && (BME.results||[]).length) {
    document.getElementById("bench-el-title").textContent = `Electron app.asar Benchmark (${BME.results[0].runs} Runs Median · ${BME.cpu||""})`;
    document.getElementById("bench-el-tbl").innerHTML =
      "<colgroup><col style='width:36%'><col style='width:11%'><col style='width:15%'><col style='width:12%'><col style='width:16%'><col style='width:10%'></colgroup>" +
      "<thead><tr><th>ASAR Archive</th><th class='num'>Size (MiB)</th><th class='num'>bundletrace (ms)</th><th class='num'>MiB/s</th><th class='num'>Python ASAR+regex (ms)</th><th class='num'>Speedup</th></tr></thead><tbody>" +
      BME.results.map(r => `<tr><td><code>${esc(r.artifact)}</code></td><td class='num'>${r.sizeMiB}</td><td class='num'>${r.bundletraceMedianMs}</td><td class='num'>${r.bundletraceThroughputMiBs}</td><td class='num'>${r.pythonAsarRegexMedianMs}</td><td class='num'>${r.speedupVsPython}x</td></tr>`).join("") +
      "</tbody>";
  } else {
    document.getElementById("bench-el-card").classList.add("hidden");
  }

  document.getElementById("search").addEventListener("input", renderTable);
  document.querySelectorAll("[data-eco]").forEach(b => b.addEventListener("click", () => {
    document.querySelectorAll("[data-eco]").forEach(x => x.classList.remove("active"));
    b.classList.add("active"); eco = b.dataset.eco; renderTable();
  }));
  document.querySelectorAll("[data-tab]").forEach(b => b.addEventListener("click", () => {
    document.querySelectorAll("[data-tab]").forEach(x => x.classList.remove("active"));
    b.classList.add("active");
    ["corpus","electron","ipc","matrix","browser","diff","bench"].forEach(t => document.getElementById("view-"+t).classList.toggle("hidden", t !== b.dataset.tab));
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
    for src in (args.corpus_json, args.corpus_csv, args.diff_json, args.bench_json, args.bench_electron_json, args.electron_json, args.browser_ext_json, args.matrix_json, args.ipc_json):
        if src and os.path.exists(src):
            shutil.copy2(src, os.path.join(args.site_dir, os.path.basename(src)))
    print(f"wrote {out_html}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
