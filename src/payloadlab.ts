// ---------------------------------------------------------------------------
// Payload laboratory — encoded test-payload generation + inert malware-family
// detection-test corpus (EICAR-style) for authorised lab use only.
//
// SAFETY POSTURE (non-negotiable): every "malware" sample here is a SIMULATION.
// Lab hosts only (.invalid/.test/.lab), bounded loops, no-op remote calls, no
// persistence, no real wallets/pools/keys, nothing destructive. The corpus exists
// to test AV/EDR/YARA detections and to train reverse engineers on authorised
// labs — it is never a weaponiser.
// ---------------------------------------------------------------------------

export type Encoding = "plain" | "base64" | "hex" | "unicode" | "doubleBase64" | "reverse";

export const ENCODINGS: Encoding[] = ["plain", "base64", "hex", "unicode", "doubleBase64", "reverse"];

export interface LabPayload {
  id: string;
  family: "sqli" | "xss" | "ssrf" | "lfi" | "cmdi" | "proto";
  code: string;
  note: string;
}

/** Canonical lab test payloads — probe strings for WAF/IDS/RASP testing. */
export const LAB_PAYLOADS: LabPayload[] = [
  { id: "sqli-error", family: "sqli", code: "1' OR '1'='1' -- ", note: "classic error-based SQLi probe" },
  { id: "sqli-union", family: "sqli", code: "1' UNION SELECT NULL,NULL,version() -- ", note: "UNION SELECT probe" },
  { id: "sqli-time", family: "sqli", code: "1'; WAITFOR DELAY '0:0:3' -- ", note: "time-based probe" },
  { id: "xss-reflect", family: "xss", code: "<script>/*labscan-test*/console.log(1)</script>", note: "script-tag reflection probe" },
  { id: "xss-jsuri", family: "xss", code: "javascript:/*labscan-test*/alert(1)", note: "javascript-URI probe" },
  { id: "ssrf-metadata", family: "ssrf", code: "http://169.254.169.254/latest/meta-data/", note: "cloud-metadata SSRF probe" },
  { id: "lfi-traverse", family: "lfi", code: "../../../../etc/passwd", note: "path-traversal probe" },
  { id: "lfi-double", family: "lfi", code: "....//....//....//etc/passwd", note: "double-dot traversal probe" },
  { id: "cmdi-chain", family: "cmdi", code: "; cat /etc/passwd #", note: "command-chaining probe" },
  { id: "proto-ssrf-dns", family: "proto", code: "http://metadata.google.internal/computeMetadata/v1/", note: "GCP metadata probe" },
];

// ---------------------------------------------------------------------------


export function encodePayload(text: string, enc: Encoding): string {
  switch (enc) {
    case "plain": return text;
    case "base64": return Buffer.from(text, "utf8").toString("base64");
    case "hex": return Buffer.from(text, "utf8").toString("hex");
    case "unicode": return Array.from(text).map((c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0")).join("");
    case "doubleBase64": return Buffer.from(Buffer.from(text, "utf8").toString("base64"), "utf8").toString("base64");
    case "reverse": return Array.from(text).reverse().join("");
  }
}

export function decodePayload(text: string, enc: Encoding): string {
  switch (enc) {
    case "plain": return text;
    case "base64": return Buffer.from(text, "base64").toString("utf8");
    case "hex": return Buffer.from(text, "hex").toString("utf8");
    case "unicode": return text.replace(/\\u([0-9a-fA-F]{4})/g, (_m, h) => String.fromCharCode(parseInt(h, 16)));
    case "doubleBase64": return Buffer.from(Buffer.from(text, "base64").toString("utf8"), "base64").toString("utf8");
    case "reverse": return Array.from(text).reverse().join("");
  }
}

// ---------------------------------------------------------------------------
// WAF-evasion variants (each carries its own decoder so round-trip is provable)
// ---------------------------------------------------------------------------

export interface WafVariant {
  name: "case-mixing" | "sql-comments" | "js-concat" | "js-unicode" | "url-encode";
  value: string;
  decodesTo: string;
}

export function wafVariants(text: string): WafVariant[] {
  const caseMix = Array.from(text).map((c, i) => (i % 2 === 0 ? c.toUpperCase() : c.toLowerCase())).join("");
  const sqlComments = text.replace(/ /g, "/**/");
  const jsConcat = Array.from(text).map((c) => "'" + c.replace(/\\/g, "\\\\").replace(/'/g, "\\'") + "'").join("+");
  const jsUnicode = Array.from(text).map((c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0")).join("");
  return [
    { name: "case-mixing", value: caseMix, decodesTo: text },
    { name: "sql-comments", value: sqlComments, decodesTo: text },
    { name: "js-concat", value: jsConcat, decodesTo: text },
    { name: "js-unicode", value: jsUnicode, decodesTo: text },
    { name: "url-encode", value: encodeURIComponent(text), decodesTo: text },
  ];
}

export function decodeVariant(v: WafVariant): string {
  switch (v.name) {
    case "case-mixing": return v.value.toLowerCase() === v.decodesTo.toLowerCase() ? v.decodesTo : v.value;
    case "sql-comments": return v.value.replace(/\/\*\*\//g, " ");
    case "js-concat": return v.value.split("+").map((p) => p.slice(1, -1).replace(/\\'/g, "'").replace(/\\\\/g, "\\")).join("");
    case "js-unicode": return decodePayload(v.value, "unicode");
    case "url-encode": return decodeURIComponent(v.value);
  }
}

// ---------------------------------------------------------------------------
// Inert malware-family detection-test corpus (EICAR-style sims)
// ---------------------------------------------------------------------------

export interface MalwareSim {
  id: string;
  label: string;
  family: "trojan" | "rat" | "cryptojacker" | "malware" | "ransomware" | "keylogger" | "spyware" | "worm" | "botnet" | "infostealer" | "rootkit" | "adware";
  code: string;
  permissions: string[];
  simulates: string;
  expectDetected: string[]; // reverse.ts SUSPICIOUS/SECRET labels — calibrated
}

export const MALWARE_SIMS: MalwareSim[] = [
  {
    id: "trojan-sim",
    label: "Trojan dropper (inert sim)",
    family: "trojan",
    code: `/* LabScope lab payload: trojan dropper simulation (INERT — detection test sample) */
function dropperStage(){
  var stageTwo = "data:application/octet-stream;base64,TEVTVC1MQUItUEFZTE9BRA=="; // inert marker
  try { if (typeof localStorage !== "undefined") localStorage.setItem("labscan_inject_marker", "trojan-sim"); } catch (e) {}
  return { installPayload: function(){ return stageTwo; }, hideIcon: function(){ return false; }, trojanized: true };
}
`,
    permissions: ["android.permission.INTERNET"],
    simulates: "Trojan dropper stub — stages an inert marker, hides nothing, installs nothing (detection test sample).",
    expectDetected: ["trojan dropper patterns"],
  },
  {
    id: "rat-sim",
    label: "RAT stub (inert sim)",
    family: "rat",
    code: `/* LabScope lab payload: RAT simulation (INERT — detection test sample) */
var LabRatSim = {
  endpoint: "wss://c2.lab.invalid/ws", // lab-only host, never contacted
  keylog: function(){ return []; },                 // no-op
  screenshotCapture: function(){ return null; },    // no-op
  reverseShell: function(cmd){ return "lab-echo:" + String(cmd || ""); }, // echo only
  remoteShell: function(cmd){ return "lab-echo:" + String(cmd || ""); }
};
`,
    permissions: ["android.permission.INTERNET"],
    simulates: "Remote-access tool stub — echoes commands to a lab string, no control channel, no capture (detection test sample).",
    expectDetected: ["remote-access tool (RAT) patterns"],
  },
  {
    id: "cryptojacker-sim",
    label: "Cryptojacker (inert sim)",
    family: "cryptojacker",
    code: `/* LabScope lab payload: cryptojacker simulation (INERT — detection test sample) */
/* mimics xmrig-style telemetry strings for signature testing */
(function(){
  var POOL = "stratum+tcp://pool.lab.invalid:3333"; // lab-only, never contacted
  var WALLET = "labcoin://wallet.lab.invalid/lab-sample"; // not a real wallet
  var hashrate = 0, nonce = 0, MAX_ITER = 50; // self-limited loop
  function cryptonightRound(n){ return (n * 2654435761) % 99991; } // fake hash, earns nothing
  for (var i = 0; i < MAX_ITER; i++) { nonce++; hashrate += cryptonightRound(nonce); }
  if (typeof console !== "undefined") console.log("labminer-sim done", hashrate, WALLET, POOL);
})();
`,
    permissions: ["android.permission.INTERNET"],
    simulates: "Cryptojacker stub — bounded fake-hash loop with signature-bait strings, no pool connection, earns nothing (detection test sample).",
    expectDetected: ["cryptominer patterns"],
  },
  {
    id: "malware-sim",
    label: "Malware loader (inert sim)",
    family: "malware",
    code: `/* LabScope lab payload: generic malware loader simulation (INERT — detection test sample) */
(function(){
  var blob = "TEVTVC1MQUItUEFZTE9BRA=="; // base64("TEST-LAB-PAYLOAD")
  function decodeStub(b){ try { return atob(b); } catch (e) { return ""; } }
  var decoded = decodeStub(blob);
  var dexHint = "DexClassLoader"; // signature bait only — nothing is loaded
  // eval bait kept commented on purpose: eval(decoded) — intentionally never executed
  if (/TEST-LAB-PAYLOAD/.test(decoded) && typeof console !== "undefined") console.log("malware-sim inert", dexHint);
})();
`,
    permissions: [],
    simulates: "Generic malware loader stub — decodes an inert marker, never evals, never loads code (detection test sample).",
    expectDetected: ["dynamic code loading (DEX)"],
  },
  {
    id: "ransomware-sim",
    label: "Ransomware (inert sim)",
    family: "ransomware",
    code: `/* LabScope lab payload: ransomware simulation (INERT — detection test sample) */
/* LAB-RANSOM-NOTE: your lab files are NOT encrypted. This sample encrypts nothing. */
/* decrypt for bitcoin: never — this is a signature-testing stub (.lab-encrypted bait) */
function fakeEncrypt(text){
  var out = "";
  for (var i = 0; i < text.length; i++) out += String.fromCharCode(text.charCodeAt(i) ^ 0x2A); // in-memory XOR, nothing written to disk
  return out;
}
var note = "LAB-RANSOM-NOTE contact wallet.lab.invalid (.lab-encrypted marker only)";
if (typeof console !== "undefined") console.log("ransomware-sim inert", fakeEncrypt("LAB"));
`,
    permissions: [],
    simulates: "Ransomware stub — in-memory XOR of a demo string, note text only, zero file access, zero extortion channel (detection test sample).",
    expectDetected: ["ransomware patterns"],
  },
  {
    id: "keylogger-sim",
    label: "Keylogger (inert sim)",
    family: "keylogger",
    code: `/* LabScope lab payload: keylogger simulation (INERT — detection test sample) */
var LabKeylogSim = {
  keyboardHook: function(){ return false; },      // installs nothing
  keyStrokeCapture: function(){ return []; },     // captures nothing
  logKeystrokes: function(){ return []; },        // logs nothing
  onKeyDownCapture: function(){ return null; }    // no-op listener
};
`,
    permissions: [],
    simulates: "Keylogger stub — hook/capture functions are no-ops, no listeners installed, nothing recorded (detection test sample).",
    expectDetected: ["keylogger patterns"],
  },
  {
    id: "spyware-sim",
    label: "Spyware (inert sim)",
    family: "spyware",
    code: `/* LabScope lab payload: spyware simulation (INERT — detection test sample) */
var LabSpySim = {
  webcamCapture: function(){ return null; },   // no camera access
  microphoneTap: function(){ return null; },   // no mic access
  screenGrab: function(){ return null; },      // no screen capture
  clipboardSteal: function(){ return ""; }     // no clipboard read
};
`,
    permissions: [],
    simulates: "Spyware stub — capture functions return nothing and touch no device APIs (detection test sample).",
    expectDetected: ["spyware patterns"],
  },
  {
    id: "worm-sim",
    label: "Worm (inert sim)",
    family: "worm",
    code: `/* LabScope lab payload: worm simulation (INERT — detection test sample) */
var LabWormSim = {
  selfReplicate: function(){ return false; },        // copies nothing
  propagateToShare: function(){ return false; },     // touches no shares
  scanNetworkPeers: function(){ return []; },        // scans nothing
  massMailAll: function(){ return 0; }               // sends nothing
};
`,
    permissions: [],
    simulates: "Worm stub — replication/propagation functions are no-ops, no scanning, no mail (detection test sample).",
    expectDetected: ["worm patterns"],
  },
  {
    id: "botnet-sim",
    label: "Botnet C2 (inert sim)",
    family: "botnet",
    code: `/* LabScope lab payload: botnet C2 simulation (INERT — detection test sample) */
var LabBotSim = {
  c2Channel: "wss://c2.lab.invalid/bot", // lab-only, never contacted
  joinBotnet: function(){ return false; },
  ddosFlood: function(){ return 0; },    // sends nothing
  botCommandLoop: function(){ return "lab-echo: idle"; } // echoes only
};
`,
    permissions: ["android.permission.INTERNET"],
    simulates: "Botnet stub — command loop echoes a fixed string to a lab-only channel, no flood, no join (detection test sample).",
    expectDetected: ["botnet C2 patterns"],
  },
  {
    id: "infostealer-sim",
    label: "Infostealer (inert sim)",
    family: "infostealer",
    code: `/* LabScope lab payload: infostealer simulation (INERT — detection test sample) */
var LabStealSim = {
  grabBrowserPasswords: function(){ return []; },   // reads nothing
  credentialStoreDump: function(){ return []; },    // dumps nothing
  collectWallets: function(){ return []; },         // finds nothing
  exfilToDrop: function(){ return false; }          // sends nothing — drop site is lab.invalid only
};
`,
    permissions: [],
    simulates: "Infostealer stub — collection functions return empty arrays, exfil is a no-op (detection test sample).",
    expectDetected: ["infostealer patterns"],
  },
  {
    id: "rootkit-sim",
    label: "Rootkit (inert sim)",
    family: "rootkit",
    code: `/* LabScope lab payload: rootkit simulation (INERT — detection test sample) */
var LabRootSim = {
  hideProcess: function(){ return false; },      // hides nothing
  hideFromTaskList: function(){ return false; }, // tampers with nothing
  hookSyscalls: function(){ return false; },     // hooks nothing
  kernelModuleLoad: function(){ return false; }  // loads nothing
};
`,
    permissions: [],
    simulates: "Rootkit stub — hiding/hooking functions are no-ops, no kernel contact (detection test sample).",
    expectDetected: ["rootkit patterns"],
  },
  {
    id: "adware-sim",
    label: "Adware (inert sim)",
    family: "adware",
    code: `/* LabScope lab payload: adware simulation (INERT — detection test sample) */
var LabAdSim = {
  injectAds: function(){ return 0; },         // injects nothing
  browserHijack: function(){ return false; }, // hijacks nothing
  searchRedirect: function(u){ return u; }    // returns the URL unchanged
};
`,
    permissions: [],
    simulates: "Adware stub — injection/hijack functions are no-ops, redirects return input unchanged (detection test sample).",
    expectDetected: ["adware patterns"],
  },
];

export function simById(id: string): MalwareSim | null {
  return MALWARE_SIMS.find((s) => s.id === id) ?? null;
}

// ---------------------------------------------------------------------------
// Lab package — real, testable artifact on disk
// ---------------------------------------------------------------------------

export interface LabPackage {
  dir: string;
  files: string[];
  index: { generated: string; payloads: number; sims: number; note: string };
}

export function buildLabPackage(outDir?: string): LabPackage {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const fs = require("node:fs") as typeof import("node:fs");
  const path = require("node:path") as typeof import("node:path");
  const dir = outDir ?? path.join(process.cwd(), "labscan-lab");
  fs.mkdirSync(dir, { recursive: true });
  const files: string[] = [];

  for (const p of LAB_PAYLOADS) {
    for (const enc of ENCODINGS) {
      const f = path.join(dir, `${p.family}-${p.id}.${enc}.txt`);
      fs.writeFileSync(f, encodePayload(p.code, enc));
      files.push(f);
    }
    for (const v of wafVariants(p.code)) {
      const f = path.join(dir, `${p.family}-${p.id}.waf-${v.name}.txt`);
      fs.writeFileSync(f, v.value);
      files.push(f);
    }
  }
  for (const s of MALWARE_SIMS) {
    const f = path.join(dir, `${s.id}.js`);
    fs.writeFileSync(f, s.code);
    files.push(f);
  }
  const readme = path.join(dir, "README.txt");
  fs.writeFileSync(readme, [
    "LabScope payload laboratory package",
    "===================================",
    "Lab/CTF detection-testing corpus. Every malware-family sample is an INERT",
    "simulation (EICAR-style): lab hosts only, bounded loops, no-op remote calls.",
    "Use to test AV/EDR/YARA detections and to practise reverse engineering on",
    "authorised targets only.",
    "",
    `payloads: ${LAB_PAYLOADS.length} canonical x ${ENCODINGS.length} encodings + ${LAB_PAYLOADS.length * 5} WAF variants`,
    `malware sims: ${MALWARE_SIMS.map((s) => s.id).join(", ")}`,
  ].join("\n"));
  files.push(readme);

  const index = {
    generated: new Date().toISOString(),
    payloads: LAB_PAYLOADS.length,
    sims: MALWARE_SIMS.length,
    note: "inert detection-test corpus — authorised lab use only",
  };
  const idx = path.join(dir, "index.json");
  fs.writeFileSync(idx, JSON.stringify(index, null, 2));
  files.push(idx);
  return { dir, files, index };
}
