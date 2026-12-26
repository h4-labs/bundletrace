use bt_core::ScanReport;

/// Emit a self-contained, zero-CDN offline HTML report with interactive tabs, filters, and SVG surface graph.
pub fn emit_html(report: &ScanReport) -> String {
    let embedded = serde_json::to_string(report)
        .unwrap_or_else(|_| "{}".to_string())
        .replace("</", "<\\/")
        .replace("<!--", "<\\!--");

    HTML_TEMPLATE.replace("__BUNDLETRACE_DATA__", &embedded)
}

const HTML_TEMPLATE: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>bundletrace report</title>
<style>
:root{
  --bg:#0d1117;--panel:#161b22;--border:#30363d;--fg:#e6edf3;--muted:#8b949e;
  --accent:#58a6ff;--crit:#ff7b72;--high:#f85149;--med:#d29922;--low:#3fb950;--code:#1f242c;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:13.5px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
main{max-width:1280px;margin:0 auto;padding:22px 18px 48px}
header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-end;gap:12px;border-bottom:1px solid var(--border);padding-bottom:14px;margin-bottom:18px}
h1{font-size:21px;margin:0 0 4px}
.sub{color:var(--muted);font-size:12.5px;overflow-wrap:anywhere}
.btn{background:var(--panel);border:1px solid var(--border);color:var(--fg);padding:6px 12px;border-radius:6px;cursor:pointer;font-size:12.5px}
.btn:hover{border-color:var(--accent)}
.btn.active{background:var(--accent);color:#0d1117;border-color:var(--accent);font-weight:600}
.tabs{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin-bottom:16px}
.kpi{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:10px 12px;min-width:0}
.kpi .val{font-size:22px;font-weight:700;line-height:1.15}
.kpi .lbl{font-size:11.5px;color:var(--muted);margin-top:3px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:14px;margin-bottom:16px;min-width:0}
.card h2{font-size:14.5px;margin:0 0 10px}
.toolbar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:10px}
input[type=search]{background:var(--bg);border:1px solid var(--border);color:var(--fg);padding:6px 10px;border-radius:6px;min-width:240px;font-size:12.5px}
table{width:100%;border-collapse:collapse;table-layout:fixed;font-size:12px}
th,td{padding:7px 8px;border-bottom:1px solid var(--border);text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{background:var(--code);color:var(--muted);font-weight:600}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px;background:var(--code);padding:1px 4px;border-radius:4px}
.badge{display:inline-block;padding:1px 6px;border-radius:4px;font-size:11px;font-weight:600;text-transform:uppercase}
.sev-critical{background:#3d1314;color:var(--crit);border:1px solid #8e2424}
.sev-high{background:#3a1618;color:var(--high);border:1px solid #6e2226}
.sev-medium{background:#342710;color:var(--med);border:1px solid #6b4e16}
.sev-low,.sev-info{background:#122d1b;color:var(--low);border:1px solid #245c36}
.hidden{display:none}
svg.graph{width:100%;height:auto;background:var(--bg);border:1px solid var(--border);border-radius:6px;display:block}
.note{color:var(--muted);font-size:12px;margin-top:14px}
</style>
</head>
<body>
<main>
<header>
  <div>
    <h1 id="title">bundletrace</h1>
    <div class="sub" id="subtitle"></div>
  </div>
  <button class="btn" id="dl-json">Download JSON</button>
</header>
<div class="kpis" id="kpis"></div>
<div class="tabs" id="tabs">
  <button class="btn active" data-tab="findings">Findings</button>
  <button class="btn" data-tab="endpoints">Endpoints &amp; APIs</button>
  <button class="btn" data-tab="interfaces">IPC / WebMCP / RSC</button>
  <button class="btn" data-tab="bom">SBOM / SaaS / CBOM</button>
  <button class="btn" data-tab="graph">Surface Graph</button>
</div>
<section id="panel-findings" class="card">
  <h2>Findings</h2>
  <div class="toolbar">
    <input type="search" id="f-search" placeholder="Filter by rule, file, message...">
    <button class="btn active" data-sev="all">All</button>
    <button class="btn" data-sev="critical">Critical</button>
    <button class="btn" data-sev="high">High</button>
    <button class="btn" data-sev="medium">Medium</button>
    <button class="btn" data-sev="low">Low</button>
  </div>
  <table id="findings-table"></table>
</section>
<section id="panel-endpoints" class="card hidden">
  <h2>Endpoints &amp; API Contract</h2>
  <table id="endpoints-table"></table>
</section>
<section id="panel-interfaces" class="card hidden">
  <h2>Electron IPC Bridges (Cross-File Pairing)</h2>
  <table id="ipc-bridge-table"></table>
  <h2 style="margin-top:18px">Electron IPC Channels</h2>
  <table id="ipc-table"></table>
  <h2 style="margin-top:18px">WebMCP Tools</h2>
  <table id="webmcp-table"></table>
  <h2 style="margin-top:18px">Next.js Server Actions</h2>
  <table id="sa-table"></table>
</section>
<section id="panel-bom" class="card hidden">
  <h2>External Services (SaaS-BOM)</h2>
  <table id="svc-table"></table>
  <h2 style="margin-top:18px">Cryptographic Assets (CBOM)</h2>
  <table id="crypto-table"></table>
  <h2 style="margin-top:18px">Components (SBOM)</h2>
  <table id="comp-table"></table>
</section>
<section id="panel-graph" class="card hidden">
  <h2>Artifact Surface Graph (Top Nodes)</h2>
  <div id="graph-box"></div>
</section>
<p class="note" id="limitations"></p>
</main>
<script>
const R = __BUNDLETRACE_DATA__;
function esc(s){return String(s??"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");}
let sevFilter = "all";
function renderFindings(){
  const q = (document.getElementById("f-search").value || "").toLowerCase();
  const rows = (R.findings || []).filter(f => {
    if (sevFilter !== "all" && f.severity !== sevFilter) return false;
    if (!q) return true;
    return [f.rule_id,f.title,f.file,f.message,f.snippet].join(" ").toLowerCase().includes(q);
  }).slice(0, 500);
  document.getElementById("findings-table").innerHTML =
    "<colgroup><col style='width:10%'><col style='width:15%'><col style='width:22%'><col style='width:28%'><col style='width:25%'></colgroup>" +
    "<thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Title / Message</th><th>Evidence (redacted)</th></tr></thead><tbody>" +
    (rows.length ? rows.map(f =>
      "<tr><td><span class='badge sev-"+esc(f.severity)+"'>"+esc(f.severity)+"</span><div class='sub'>"+esc(f.confidence)+"</div></td>" +
      "<td><code>"+esc(f.rule_id)+"</code>"+(f.cwe?"<div class='sub'>"+esc(f.cwe)+"</div>":"")+"</td>" +
      "<td><code>"+esc(f.file)+":"+esc(f.line)+"</code></td>" +
      "<td><strong>"+esc(f.title)+"</strong><div class='sub'>"+esc(f.message)+"</div>"+(f.taint_chain?"<div class='sub'>Chain: "+esc(f.taint_chain.join(" -> "))+"</div>":"")+"</td>" +
      "<td><code>"+esc(f.snippet)+"</code></td></tr>"
    ).join("") : "<tr><td colspan='5' class='sub'>No matching findings.</td></tr>") + "</tbody>";
}
function renderTables(){
  const eps = (R.endpoints || []).slice(0, 500);
  document.getElementById("endpoints-table").innerHTML =
    "<colgroup><col style='width:9%'><col style='width:31%'><col style='width:22%'><col style='width:18%'><col style='width:20%'></colgroup>" +
    "<thead><tr><th>Method</th><th>Path</th><th>Host</th><th>Seen In</th><th>Auth / Query</th></tr></thead><tbody>" +
    (eps.length ? eps.map(e => {
      const seen = [e.seen_in_bundle?"bundle":"",e.seen_in_har?"har":"",e.seen_in_openapi?"openapi":""].filter(Boolean).join(", ");
      return "<tr><td><code>"+esc(e.method)+"</code></td><td><code>"+esc(e.path_template)+"</code></td><td>"+esc(e.host||"-")+"</td><td>"+esc(seen)+"</td><td>"+esc((e.auth_schemes||[]).join(",")||"-")+(e.query_keys?.length?"<div class='sub'>q: "+esc(e.query_keys.join(","))+"</div>":"")+"</td></tr>";
    }).join("") : "<tr><td colspan='5' class='sub'>No endpoints extracted.</td></tr>") + "</tbody>";

  const bridges = (R.ipc_bridges || []).slice(0, 300);
  const ebBox = R.electron_binary ? `<div class="sub" style="margin-bottom:10px">Layer 1 Binary: <code>${esc(R.electron_binary.fuses?.binary_path)}</code> · grade <strong>${esc(R.electron_binary.fuses?.grade)}</strong> · Electron <code>${esc(R.electron_binary.fuses?.electron_version||"unknown")}</code> · ${esc(R.electron_binary.signing?.format)} signed=${esc(R.electron_binary.signing?.signed)} hr=${esc(R.electron_binary.signing?.hardened_runtime)}</div>` : "";
  document.getElementById("ipc-bridge-table").innerHTML =
    (ebBox ? `<caption>${ebBox}</caption>` : "") +
    "<colgroup><col style='width:24%'><col style='width:14%'><col style='width:10%'><col style='width:10%'><col style='width:12%'><col style='width:30%'></colgroup>" +
    "<thead><tr><th>Channel</th><th>Status</th><th>Callers</th><th>Handlers</th><th>Sender Check</th><th>Sink Hints</th></tr></thead><tbody>" +
    (bridges.length ? bridges.map(b => "<tr><td><code>"+esc(b.channel)+"</code></td><td><code>"+esc(b.status)+"</code></td><td>"+esc((b.callers||[]).length)+"</td><td>"+esc((b.handlers||[]).length)+"</td><td>"+(b.has_sender_check?"yes":"no")+"</td><td>"+esc((b.sink_hints||[]).join(", ")||"-")+(b.taint_confirmed?" <span class='badge sev-high'>taint</span>":"")+"</td></tr>").join("") : "<tr><td colspan='6' class='sub'>No cross-file Electron IPC bridges paired.</td></tr>") + "</tbody>";

  const ipcs = (R.ipc_channels || []).slice(0, 300);
  document.getElementById("ipc-table").innerHTML =
    "<colgroup><col style='width:12%'><col style='width:28%'><col style='width:28%'><col style='width:16%'><col style='width:16%'></colgroup>" +
    "<thead><tr><th>Dir</th><th>Channel</th><th>Location</th><th>Sender Check</th><th>Validation</th></tr></thead><tbody>" +
    (ipcs.length ? ipcs.map(c => "<tr><td><code>"+esc(c.direction)+"</code></td><td><code>"+esc(c.channel)+"</code></td><td><code>"+esc(c.file)+":"+esc(c.line)+"</code></td><td>"+(c.has_sender_check?"yes":"no")+"</td><td>"+(c.has_validation_hint?"yes":"no")+"</td></tr>").join("") : "<tr><td colspan='5' class='sub'>No Electron IPC channels found.</td></tr>") + "</tbody>";

  const wms = (R.webmcp_tools || []).slice(0, 200);
  document.getElementById("webmcp-table").innerHTML =
    "<colgroup><col style='width:20%'><col style='width:22%'><col style='width:28%'><col style='width:30%'></colgroup>" +
    "<thead><tr><th>Tool</th><th>API Flavor</th><th>Location</th><th>Flags / Indicators</th></tr></thead><tbody>" +
    (wms.length ? wms.map(w => "<tr><td><code>"+esc(w.name)+"</code></td><td>"+esc(w.api_flavor)+"</td><td><code>"+esc(w.file)+":"+esc(w.line)+"</code></td><td>"+esc((w.suspicious_indicators||[]).join(", ")||"clean")+"</td></tr>").join("") : "<tr><td colspan='4' class='sub'>No WebMCP tools detected.</td></tr>") + "</tbody>";

  const sas = (R.server_actions || []).slice(0, 200);
  document.getElementById("sa-table").innerHTML =
    "<thead><tr><th>Action ID</th><th>Export</th><th>Mechanism</th><th>Location</th></tr></thead><tbody>" +
    (sas.length ? sas.map(s => "<tr><td><code>"+esc(s.id)+"</code></td><td>"+esc(s.export_name||"-")+"</td><td>"+esc(s.mechanism)+"</td><td><code>"+esc(s.file)+":"+esc(s.line)+"</code></td></tr>").join("") : "<tr><td colspan='4' class='sub'>No Next.js Server Actions detected.</td></tr>") + "</tbody>";

  const svcs = (R.external_services || []).slice(0, 200);
  document.getElementById("svc-table").innerHTML =
    "<thead><tr><th>Host</th><th>Scheme</th><th>Category</th><th>Endpoints</th><th>Sources</th></tr></thead><tbody>" +
    (svcs.length ? svcs.map(s => "<tr><td><code>"+esc(s.host)+"</code></td><td>"+esc(s.scheme)+"</td><td>"+esc(s.category)+"</td><td>"+esc(s.endpoint_count)+"</td><td>"+esc((s.sources||[]).join(", "))+"</td></tr>").join("") : "<tr><td colspan='5' class='sub'>No external services detected.</td></tr>") + "</tbody>";

  const cas = (R.crypto_assets || []).slice(0, 200);
  document.getElementById("crypto-table").innerHTML =
    "<thead><tr><th>Algorithm</th><th>Primitive</th><th>Weak</th><th>PQC</th><th>Location</th></tr></thead><tbody>" +
    (cas.length ? cas.map(c => "<tr><td><code>"+esc(c.algorithm)+"</code></td><td>"+esc(c.primitive)+"</td><td>"+(c.is_weak?"yes":"no")+"</td><td>"+esc(c.pqc_status)+"</td><td><code>"+esc(c.file)+":"+esc(c.line)+"</code></td></tr>").join("") : "<tr><td colspan='5' class='sub'>No crypto assets flagged.</td></tr>") + "</tbody>";

  const comps = (R.components || []).slice(0, 300);
  document.getElementById("comp-table").innerHTML =
    "<thead><tr><th>Name</th><th>Version</th><th>Source</th><th>Confidence</th><th>PURL</th></tr></thead><tbody>" +
    (comps.length ? comps.map(c => "<tr><td><code>"+esc(c.name)+"</code></td><td>"+esc(c.version||"-")+"</td><td>"+esc(c.source)+"</td><td>"+esc(c.confidence)+"</td><td><code>"+esc(c.purl||"-")+"</code></td></tr>").join("") : "<tr><td colspan='5' class='sub'>No components recovered.</td></tr>") + "</tbody>";
}
function renderGraph(){
  const W=1040,H=420;
  const cols = [
    {label:"Artifact", items:[R.target||"target"], x:30, color:"#58a6ff"},
    {label:"Interfaces", items:[...(R.ipc_channels||[]).slice(0,5).map(c=>"ipc:"+c.channel),...(R.webmcp_tools||[]).slice(0,4).map(w=>"webmcp:"+w.name),...(R.server_actions||[]).slice(0,3).map(s=>"rsc:"+s.id.slice(0,10))], x:290, color:"#d29922"},
    {label:"Endpoints", items:(R.endpoints||[]).slice(0,10).map(e=>e.method+" "+e.path_template), x:560, color:"#3fb950"},
    {label:"External Hosts", items:(R.external_services||[]).slice(0,10).map(s=>s.host), x:820, color:"#f85149"},
  ];
  let svg = `<svg class="graph" viewBox="0 0 ${W} ${H}" xmlns="http://www.w3.org/2000/svg">`;
  const positions = cols.map(c => {
    const list = c.items.length ? c.items : ["(none)"];
    const step = Math.min(34, (H - 64) / Math.max(list.length, 1));
    return list.map((txt, i) => ({txt: txt.slice(0, 28), x: c.x, y: 46 + i * step, color: c.color}));
  });
  for (let i = 0; i < positions.length - 1; i++) {
    for (const a of positions[i]) {
      for (const b of positions[i+1].slice(0, 4)) {
        svg += `<line x1="${a.x+190}" y1="${a.y+11}" x2="${b.x}" y2="${b.y+11}" stroke="#30363d" stroke-width="1"/>`;
      }
    }
  }
  cols.forEach((c, ci) => {
    svg += `<text x="${c.x}" y="26" fill="#8b949e" font-size="11" font-weight="600">${esc(c.label)}</text>`;
    for (const n of positions[ci]) {
      svg += `<rect x="${n.x}" y="${n.y}" width="190" height="22" rx="4" fill="#161b22" stroke="${n.color}" stroke-width="1"/>`;
      svg += `<text x="${n.x+7}" y="${n.y+15}" fill="#e6edf3" font-size="10.5" font-family="ui-monospace,monospace">${esc(n.txt)}</text>`;
    }
  });
  svg += "</svg>";
  document.getElementById("graph-box").innerHTML = svg;
}
function init(){
  document.getElementById("title").textContent = "bundletrace — " + (R.target || "");
  document.getElementById("subtitle").textContent =
    `${R.artifact_kind} · sha256:${(R.target_digest_sha256||"").slice(0,16)} · ${R.stats?.files_scanned||0} files · ${R.stats?.duration_ms||0} ms · ${R.generated_at||""}`;
  const c = {critical:0,high:0,medium:0,low:0,info:0};
  for (const f of R.findings||[]) c[f.severity] = (c[f.severity]||0)+1;
  document.getElementById("kpis").innerHTML = [
    ["Critical / High", (c.critical+c.high), "var(--high)"],
    ["Medium", c.medium, "var(--med)"],
    ["Endpoints", (R.endpoints||[]).length, "var(--accent)"],
    ["External Services", (R.external_services||[]).length, "var(--fg)"],
    ["IPC / WebMCP / RSC", (R.ipc_channels||[]).length + (R.webmcp_tools||[]).length + (R.server_actions||[]).length, "var(--fg)"],
    ["SBOM / CBOM", (R.components||[]).length + " / " + (R.crypto_assets||[]).length, "var(--fg)"],
  ].map(([l,v,col]) => `<div class="kpi"><div class="val" style="color:${col}">${esc(v)}</div><div class="lbl">${esc(l)}</div></div>`).join("");
  document.getElementById("limitations").textContent = "Limitations: " + (R.limitations||[]).join(" ");
  renderFindings(); renderTables(); renderGraph();
  document.getElementById("f-search").addEventListener("input", renderFindings);
  document.querySelectorAll("[data-sev]").forEach(b => b.addEventListener("click", () => {
    document.querySelectorAll("[data-sev]").forEach(x => x.classList.remove("active"));
    b.classList.add("active"); sevFilter = b.dataset.sev; renderFindings();
  }));
  document.querySelectorAll("[data-tab]").forEach(b => b.addEventListener("click", () => {
    document.querySelectorAll("[data-tab]").forEach(x => x.classList.remove("active"));
    b.classList.add("active");
    ["findings","endpoints","interfaces","bom","graph"].forEach(t => {
      document.getElementById("panel-"+t).classList.toggle("hidden", t !== b.dataset.tab);
    });
  }));
  document.getElementById("dl-json").addEventListener("click", () => {
    const blob = new Blob([JSON.stringify(R, null, 2)], {type:"application/json"});
    const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = "bundletrace-report.json"; a.click();
  });
}
init();
</script>
</body>
</html>
"##;
