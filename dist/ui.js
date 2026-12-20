"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.startUi = startUi;
const node_http_1 = __importDefault(require("node:http"));
const report_1 = require("./report");
const scan_1 = require("./scan");
const HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LabScope — authorised lab scanner</title>
<style>
  * { box-sizing: border-box; }
  body { margin:0; font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; background:#0b1220; color:#e6edf7; }
  .wrap { max-width: 920px; margin: 0 auto; padding: 20px 16px 48px; }
  header h1 { font-size: 22px; margin: 0; letter-spacing: .2px; }
  header h1 .dot { color:#4da3ff; }
  header p { margin: 4px 0 18px; color:#93a5c0; font-size: 13px; }
  .card { background:#111a2e; border:1px solid #22304d; border-radius:16px; padding:18px; }
  .scanrow { display:flex; gap:10px; flex-wrap:wrap; align-items:stretch; }
  #target { flex:1 1 280px; font-size:16px; padding:12px 14px; border-radius:12px; border:1px solid #2b3d5f; background:#0d1626; color:#e6edf7; outline:none; }
  #target:focus { border-color:#4da3ff; }
  .efforts { display:flex; border:1px solid #2b3d5f; border-radius:12px; overflow:hidden; }
  .effort-btn { background:#0d1626; color:#9fb3d1; border:none; padding:8px 14px; cursor:pointer; display:flex; flex-direction:column; align-items:center; min-width:76px; }
  .effort-btn + .effort-btn { border-left:1px solid #2b3d5f; }
  .effort-btn .en { font-size:14px; font-weight:700; }
  .effort-btn .es { font-size:10px; opacity:.75; margin-top:1px; }
  .effort-btn.sel { background:#1d3a66; color:#ffffff; }
  .effort-btn.sel .es { color:#9fc6ff; }
  #scanBtn { background:#2f7df6; color:#fff; border:none; border-radius:12px; padding:12px 26px; font-size:16px; font-weight:700; cursor:pointer; }
  #scanBtn:disabled { opacity:.5; cursor:wait; }
  .opts { display:flex; gap:18px; flex-wrap:wrap; margin-top:12px; font-size:13px; color:#b9c9df; align-items:center; }
  .opts label { display:flex; gap:7px; align-items:center; cursor:pointer; }
  .opts.attention { outline:2px solid #ffb224; border-radius:8px; }
  details { margin-top:10px; font-size:13px; color:#93a5c0; }
  details textarea { width:100%; margin-top:8px; background:#0d1626; color:#e6edf7; border:1px solid #2b3d5f; border-radius:10px; padding:10px; font-family:ui-monospace, monospace; font-size:12px; }
  #step { margin:14px 2px 0; font-size:13px; color:#9fc6ff; min-height:18px; font-family:ui-monospace, monospace; }
  .bar { height:5px; border-radius:3px; background:#1b2a45; overflow:hidden; margin-top:8px; display:none; }
  .bar::after { content:""; display:block; width:35%; height:100%; background:#4da3ff; border-radius:3px; animation:slide 1.1s infinite ease-in-out; }
  @keyframes slide { 0%{transform:translateX(-60%)} 100%{transform:translateX(320%)} }
  #actions { display:none; gap:8px; margin-top:16px; flex-wrap:wrap; }
  #actions button { background:#16263f; color:#cfe2ff; border:1px solid #2b3d5f; border-radius:10px; padding:8px 14px; cursor:pointer; font-size:13px; }
  #results { margin-top:18px; display:flex; flex-direction:column; gap:12px; }
  .summary { background:#0f2138; border:1px solid #2f6db3; border-radius:14px; padding:14px 16px; }
  .summary h3 { margin:0 0 8px; font-size:14px; color:#9fc6ff; }
  .summary li { margin:4px 0; font-size:14px; line-height:1.45; }
  .section { background:#111a2e; border:1px solid #22304d; border-radius:14px; padding:12px 16px; }
  .section h3 { margin:2px 0 10px; font-size:13px; text-transform:uppercase; letter-spacing:.8px; color:#8fb3e8; }
  .finding { display:flex; gap:9px; padding:5px 0; border-top:1px solid #1b2a45; font-size:13.5px; line-height:1.45; }
  .finding:first-of-type { border-top:none; }
  .pill { flex:0 0 auto; font-size:10.5px; font-weight:800; padding:2px 8px; border-radius:99px; height:fit-content; margin-top:1px; }
  .sev-PASS { background:#123524; color:#7ce2a8; }
  .sev-WARN { background:#3a2d10; color:#ffd166; }
  .sev-FAIL { background:#3d1717; color:#ff8a80; }
  .sev-INFO { background:#1b2a45; color:#9fb3d1; }
  .f-title { font-weight:600; }
  .f-detail { color:#93a5c0; }
  .empty { color:#93a5c0; font-size:14px; padding:8px 2px; }
  footer { margin-top:22px; font-size:12px; color:#5f748f; text-align:center; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1><span class="dot">●</span> LabScope</h1>
    <p>Authorised lab / CTF security auditor — DNS, ports, HTTP headers, TLS, and (Max only) brute-force checks.</p>
  </header>

  <div class="card">
    <div class="scanrow">
      <input id="target" type="text" inputmode="url" autocomplete="off" spellcheck="false"
             placeholder="Paste website URL, domain or IP — e.g. https://lab.local or 192.168.1.5">
      <div class="efforts" id="efforts">
        <button type="button" class="effort-btn" data-effort="1"><span class="en">Lite</span><span class="es">1 · fast recon</span></button>
        <button type="button" class="effort-btn sel" data-effort="2"><span class="en">Medium</span><span class="es">2 · standard</span></button>
        <button type="button" class="effort-btn" data-effort="3"><span class="en">Max</span><span class="es">3 · + brute force</span></button>
      </div>
      <button id="scanBtn" type="button">Scan</button>
    </div>

    <div class="opts" id="authRow">
      <label><input type="checkbox" id="auth"> I own this target or have permission to test it (required for Max brute-force)</label>
      <label id="bruteRow" style="display:none"><input type="checkbox" id="bruteLogin"> Also try default/lab logins</label>
    </div>

    <details id="credsDetails" style="display:none">
      <summary>Lab credentials (optional, one per line: user:password)</summary>
      <textarea id="creds" rows="4" placeholder="admin:labpass123"></textarea>
    </details>

    <div id="step"></div>
    <div class="bar" id="bar"></div>
    <div id="actions">
      <button type="button" id="copyBtn">Copy report</button>
      <button type="button" id="mdBtn">Download .md</button>
      <button type="button" id="jsonBtn">Download .json</button>
    </div>
  </div>

  <div id="results"><div class="empty">Results will appear here. Only scan targets you are authorised to test.</div></div>

  <footer>LabScope — scan only systems you own or are authorised to test (lab / CTF).</footer>
</div>

<script>
var state = { effort: 2, scanning: false, done: null };
function $(id){ return document.getElementById(id); }
function esc(s){ return String(s==null?"":s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;"); }

var effortBtns = document.querySelectorAll(".effort-btn");
effortBtns.forEach(function(b){
  b.addEventListener("click", function(){
    effortBtns.forEach(function(x){ x.classList.remove("sel"); });
    b.classList.add("sel");
    state.effort = parseInt(b.getAttribute("data-effort"), 10);
    var max = state.effort === 3;
    $("bruteRow").style.display = max ? "" : "none";
    $("credsDetails").style.display = (max && $("bruteLogin").checked) ? "" : "none";
    if (!max) $("bruteLogin").checked = false;
  });
});
$("bruteLogin").addEventListener("change", function(){
  $("credsDetails").style.display = this.checked ? "" : "none";
});
$("target").addEventListener("keydown", function(e){ if (e.key === "Enter") startScan(); });
$("scanBtn").addEventListener("click", startScan);

function setScanning(on){
  state.scanning = on;
  $("scanBtn").disabled = on;
  $("scanBtn").textContent = on ? "Scanning…" : "Scan";
  $("bar").style.display = on ? "block" : "none";
  if (!on) $("step").textContent = "";
}
function setStep(msg){ $("step").textContent = msg ? ("▸ " + msg) : ""; }

function startScan(){
  if (state.scanning) return;
  var target = $("target").value.trim();
  if (!target){ setStep("Enter a website, domain or IP first."); $("target").focus(); return; }
  var authorised = $("auth").checked;
  if (state.effort === 3 && !authorised){
    $("authRow").classList.add("attention");
    setStep("Max effort needs the authorised confirmation — tick the box (lab/CTF or written permission only).");
    setTimeout(function(){ $("authRow").classList.remove("attention"); }, 6000);
    return;
  }
  $("authRow").classList.remove("attention");
  $("actions").style.display = "none";
  state.done = null;
  $("results").innerHTML = '<div class="empty">Working… steps will stream here.</div>';
  setScanning(true);
  setStep("starting");
  var payload = {
    target: target, effort: state.effort, authorised: authorised,
    bruteLogin: state.effort === 3 && $("bruteLogin").checked,
    credsText: $("creds").value
  };
  fetch("/scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) })
    .then(function(res){
      var reader = res.body.getReader();
      var dec = new TextDecoder();
      var buf = "";
      function pump(){
        return reader.read().then(function(kv){
          if (kv.done) return;
          buf += dec.decode(kv.value, { stream: true });
          var parts = buf.split("\n\n");
          buf = parts.pop() || "";
          parts.forEach(function(part){
            var lines = part.split("\n");
            for (var i=0;i<lines.length;i++){
              var line = lines[i].trim();
              if (line.indexOf("data: ") === 0){
                try { handle(JSON.parse(line.slice(6))); } catch(e) {}
              }
            }
          });
          return pump();
        });
      }
      return pump();
    })
    .catch(function(e){ setStep("Error: " + e.message); setScanning(false); });
}

function handle(ev){
  if (ev.type === "step"){ setStep(ev.msg); }
  else if (ev.type === "done"){ state.done = ev; renderDone(ev); setScanning(false); }
  else if (ev.type === "error"){ setStep("Error: " + (ev.message || "failed")); setScanning(false); }
}

function renderDone(ev){
  var html = "";
  if (ev.summary && ev.summary.length){
    html += '<div class="summary"><h3>In plain words</h3><ul style="margin:0;padding-left:18px">';
    ev.summary.forEach(function(s){ html += "<li>" + esc(s) + "</li>"; });
    html += "</ul></div>";
  }
  var order = [], by = {};
  (ev.findings || []).forEach(function(f){
    if (!by[f.section]){ by[f.section] = []; order.push(f.section); }
    by[f.section].push(f);
  });
  order.forEach(function(sec){
    html += '<div class="section"><h3>' + esc(sec) + "</h3>";
    by[sec].forEach(function(f){
      html += '<div class="finding"><span class="pill sev-' + esc(f.sev) + '">' + esc(f.sev) + "</span><div><span class=\"f-title\">" + esc(f.title) + "</span>" + (f.detail ? ' <span class="f-detail">— ' + esc(f.detail) + "</span>" : "") + "</div></div>";
    });
    html += "</div>";
  });
  if (!order.length) html = '<div class="empty">No findings.</div>';
  $("results").innerHTML = html;
  $("actions").style.display = "flex";
}

function download(name, content, type){
  var blob = new Blob([content], { type: type });
  var a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  document.body.appendChild(a);
  a.click();
  setTimeout(function(){ URL.revokeObjectURL(a.href); a.remove(); }, 500);
}
$("copyBtn").addEventListener("click", function(){
  if (!state.done) return;
  var text = state.done.text || "";
  if (navigator.clipboard && navigator.clipboard.writeText){
    navigator.clipboard.writeText(text).then(function(){ setStep("Report copied."); });
  } else {
    var ta = document.createElement("textarea");
    ta.value = text; document.body.appendChild(ta); ta.select();
    try { document.execCommand("copy"); setStep("Report copied."); } catch(e) { setStep("Copy failed — use Download."); }
    ta.remove();
  }
});
$("mdBtn").addEventListener("click", function(){ if (state.done) download("labscan-report.md", state.done.md || "", "text/markdown"); });
$("jsonBtn").addEventListener("click", function(){ if (state.done) download("labscan-report.json", state.done.json || "", "application/json"); });
</script>
</body>
</html>`;
function startUi(port = 8790) {
    const server = node_http_1.default.createServer((req, res) => {
        const url = req.url ?? "/";
        if (req.method === "GET" && (url === "/" || url === "/index.html")) {
            res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
            res.end(HTML);
            return;
        }
        if (req.method === "GET" && url === "/health") {
            res.writeHead(200, { "content-type": "application/json" });
            res.end(JSON.stringify({ ok: true, app: "LabScope UI" }));
            return;
        }
        if (req.method === "POST" && url === "/scan") {
            const chunks = [];
            let size = 0;
            req.on("data", (d) => {
                size += d.length;
                if (size > 200_000) {
                    req.destroy();
                    return;
                }
                chunks.push(d);
            });
            req.on("end", async () => {
                let opts = {};
                try {
                    opts = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
                }
                catch {
                    res.writeHead(400, { "content-type": "application/json" });
                    res.end(JSON.stringify({ error: "bad json" }));
                    return;
                }
                const effortRaw = parseInt(String(opts.effort ?? "2"), 10);
                const effort = Number.isNaN(effortRaw) ? 2 : Math.min(3, Math.max(1, effortRaw));
                res.writeHead(200, {
                    "content-type": "text/event-stream",
                    "cache-control": "no-cache",
                    connection: "keep-alive",
                });
                const send = (obj) => { res.write("data: " + JSON.stringify(obj) + "\n\n"); };
                const r = new report_1.Report();
                try {
                    const code = await (0, scan_1.runScan)({
                        target: String(opts.target ?? ""),
                        effort,
                        authorised: !!opts.authorised,
                        bruteLogin: !!opts.bruteLogin,
                        credsText: opts.credsText ? String(opts.credsText) : undefined,
                        loginUrl: opts.loginUrl ? String(opts.loginUrl) : undefined,
                        userField: "username",
                        passField: "password",
                        timeoutMs: 900,
                    }, r, (msg) => send({ type: "step", msg }));
                    const meta = {
                        target: String(opts.target ?? ""),
                        effort,
                        effortName: (0, scan_1.effortName)(effort),
                        authorised: !!opts.authorised,
                        date: new Date().toISOString(),
                    };
                    send({
                        type: "done",
                        code,
                        text: r.toText(false),
                        md: r.toMarkdown(meta),
                        json: r.toJSON(meta),
                        summary: r.summary,
                        findings: r.findings,
                        counts: r.counts(),
                    });
                }
                catch (e) {
                    send({ type: "error", message: String(e?.message ?? e) });
                }
                res.end();
            });
            return;
        }
        res.writeHead(404, { "content-type": "text/plain" });
        res.end("not found");
    });
    server.listen(port, "0.0.0.0", () => {
        console.log(`LabScope UI running: http://127.0.0.1:${port}`);
        console.log(`On the same phone, open that address in your browser.`);
    });
}
