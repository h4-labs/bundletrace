use bt_diff::DiffReport;

/// Emit a zero-CDN interactive HTML diff report comparing two bundletrace releases/snapshots.
pub fn emit_diff_html(diff: &DiffReport) -> String {
    let embedded = serde_json::to_string(diff)
        .unwrap_or_else(|_| "{}".to_string())
        .replace("</", "<\\/")
        .replace("<!--", "<\\!--");
    DIFF_HTML_TEMPLATE.replace("__BUNDLETRACE_DIFF__", &embedded)
}

const DIFF_HTML_TEMPLATE: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>bundletrace diff</title>
<style>
:root{
  --bg:#0d1117;--panel:#161b22;--border:#30363d;--fg:#e6edf3;--muted:#8b949e;
  --accent:#58a6ff;--good:#2ea043;--bad:#f85149;--warn:#d29922;--code:#1f242c;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:13.5px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
main{max-width:1200px;margin:0 auto;padding:24px 18px 48px}
header{border-bottom:1px solid var(--border);padding-bottom:14px;margin-bottom:18px}
h1{font-size:21px;margin:0 0 4px}
.sub{color:var(--muted);font-size:12.5px;overflow-wrap:anywhere}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin-bottom:18px}
.kpi{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:11px 12px}
.kpi .val{font-size:21px;font-weight:700}
.kpi .lbl{color:var(--muted);font-size:11.5px;margin-top:3px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:14px;margin-bottom:16px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:14px;min-width:0}
.card h2{font-size:14.5px;margin:0 0 10px}
ul{margin:0;padding-left:18px;font-size:12.5px}
li{margin-bottom:4px;overflow-wrap:anywhere}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px;background:var(--code);padding:1px 4px;border-radius:4px}
.add{color:var(--warn)}
.rem{color:var(--good)}
.reg{color:var(--bad)}
</style>
</head>
<body>
<main>
<header>
  <h1>bundletrace release diff</h1>
  <div class="sub" id="sub"></div>
</header>
<div class="kpis" id="kpis"></div>
<div class="grid">
  <div class="card"><h2>Endpoints Added / Removed</h2><ul id="ep-list"></ul></div>
  <div class="card"><h2>External Hosts Added / Removed</h2><ul id="svc-list"></ul></div>
</div>
<div class="grid">
  <div class="card"><h2>IPC, WebMCP &amp; Permission Changes</h2><ul id="iface-list"></ul></div>
  <div class="card"><h2>Components Added / Updated / Removed</h2><ul id="comp-list"></ul></div>
</div>
<div class="card"><h2>Findings Delta (New vs Resolved)</h2><ul id="find-list"></ul></div>
</main>
<script>
const D = __BUNDLETRACE_DIFF__;
function esc(s){return String(s??"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");}
function fill(id, items, empty){
  document.getElementById(id).innerHTML = items.length ? items.join("") : `<li class="sub">${esc(empty)}</li>`;
}
document.getElementById("sub").textContent = `${D.before_target} -> ${D.after_target}`;
document.getElementById("kpis").innerHTML = [
  ["Endpoints", `+${(D.endpoints_added||[]).length} / -${(D.endpoints_removed||[]).length}`, "var(--accent)"],
  ["External Hosts", `+${(D.services_added||[]).length} / -${(D.services_removed||[]).length}`, "var(--warn)"],
  ["IPC Regressions", (D.ipc_regressions||[]).length, (D.ipc_regressions||[]).length?"var(--bad)":"var(--good)"],
  ["WebMCP Changed", (D.webmcp_changed||[]).length, (D.webmcp_changed||[]).length?"var(--bad)":"var(--good)"],
  ["Perms Added", (D.permissions_added||[]).length, (D.permissions_added||[]).length?"var(--warn)":"var(--good)"],
  ["Findings Delta", `+${(D.findings_new||[]).length} / -${(D.findings_resolved||[]).length}`, (D.findings_new||[]).length?"var(--bad)":"var(--good)"],
].map(([l,v,c]) => `<div class="kpi"><div class="val" style="color:${c}">${esc(v)}</div><div class="lbl">${esc(l)}</div></div>`).join("");

fill("ep-list", [
  ...(D.endpoints_added||[]).map(x=>`<li class="add">+ <code>${esc(x)}</code></li>`),
  ...(D.endpoints_removed||[]).map(x=>`<li class="rem">- <code>${esc(x)}</code></li>`),
  ...(D.auth_changes||[]).map(x=>`<li class="reg">! auth/scheme shift <code>${esc(x.method)} ${esc(x.path_template)}</code></li>`),
], "No endpoint delta.");

fill("svc-list", [
  ...(D.services_added||[]).map(x=>`<li class="add">+ <code>${esc(x)}</code></li>`),
  ...(D.services_removed||[]).map(x=>`<li class="rem">- <code>${esc(x)}</code></li>`),
], "No external host delta.");

fill("iface-list", [
  ...(D.ipc_regressions||[]).map(x=>`<li class="reg">! IPC <code>${esc(x.channel)}</code>: ${esc(x.reason)}</li>`),
  ...(D.webmcp_changed||[]).map(x=>`<li class="reg">! WebMCP schema drift: <code>${esc(x.name)}</code></li>`),
  ...(D.webmcp_added||[]).map(x=>`<li class="add">+ WebMCP <code>${esc(x)}</code></li>`),
  ...(D.permissions_added||[]).map(x=>`<li class="add">+ permission <code>${esc(x)}</code></li>`),
  ...(D.crypto_regressions||[]).map(x=>`<li class="reg">! weak crypto <code>${esc(x)}</code></li>`),
], "No interface or permission regressions.");

fill("comp-list", [
  ...(D.components_added||[]).map(c=>`<li class="add">+ <code>${esc(c.name)}@${esc(c.after_version||"?")}</code></li>`),
  ...(D.components_updated||[]).map(c=>`<li>~ <code>${esc(c.name)}</code> ${esc(c.before_version||"?")} -> ${esc(c.after_version||"?")}</li>`),
  ...(D.components_removed||[]).map(c=>`<li class="rem">- <code>${esc(c.name)}@${esc(c.before_version||"?")}</code></li>`),
], "No component changes.");

fill("find-list", [
  ...(D.findings_new||[]).map(f=>`<li class="reg">+ [${esc(f.severity)}] <code>${esc(f.rule_id)}</code> ${esc(f.file)}:${esc(f.line)} — ${esc(f.title)}</li>`),
  ...(D.findings_resolved||[]).map(f=>`<li class="rem">- [${esc(f.severity)}] <code>${esc(f.rule_id)}</code> ${esc(f.file)}:${esc(f.line)} — ${esc(f.title)}</li>`),
], "No finding delta.");
</script>
</body>
</html>
"##;
