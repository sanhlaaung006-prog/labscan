// Unit tests for src/payloadlab.ts (payload laboratory + inert malware sims).
const pl = require("../dist/payloadlab.js");
const { zipWrite, zipRead, injectArtifact } = require("../dist/apkbuilder.js");
const { analyzeBuffer } = require("../dist/reverse.js");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

module.exports = async function run() {
  let pass = 0, fail = 0;
  const check = (name, cond, extra = "") => {
    console.log(`${cond ? "PASS" : "FAIL"}  ${name}${extra ? "  — " + extra : ""}`);
    cond ? pass++ : fail++;
  };

  // --- encoding round-trips ---
  const sample = "1' UNION SELECT NULL,version() -- \u00b7 lab";
  for (const enc of pl.ENCODINGS) {
    const e = pl.encodePayload(sample, enc);
    const d = pl.decodePayload(e, enc);
    check(`round-trip ${enc}`, d === sample, enc === "plain" ? "" : e.slice(0, 24));
    if (enc !== "plain") check(`${enc} differs from plain`, e !== sample);
  }

  // --- WAF variants decode back ---
  const vs = pl.wafVariants(sample);
  check("wafVariants returns 5", vs.length === 5);
  for (const v of vs) {
    check(`variant ${v.name} round-trips`, pl.decodeVariant(v) === v.decodesTo && v.decodesTo === sample, v.value.slice(0, 30));
    check(`variant ${v.name} is transformed`, v.value !== sample);
  }

  // --- canonical payloads ---
  check("LAB_PAYLOADS has 10", pl.LAB_PAYLOADS.length === 10);
  check("payload families covered", new Set(pl.LAB_PAYLOADS.map((p) => p.family)).size >= 5);

  // --- malware sims: shape + calibration labels exist as declared ---
  check("MALWARE_SIMS has 12", pl.MALWARE_SIMS.length === 12);
  const fams = pl.MALWARE_SIMS.map((s) => s.family).sort().join(",");
  check("12 distinct malware families", fams === "adware,botnet,cryptojacker,infostealer,keylogger,malware,ransomware,rat,rootkit,spyware,trojan,worm", fams);
  for (const s of pl.MALWARE_SIMS) {
    check(`${s.id} declares expectDetected`, Array.isArray(s.expectDetected) && s.expectDetected.length > 0);
    check(`${s.id} carries simulates text`, /inert|detection test/i.test(s.simulates));
  }

  // --- sims are INERT: lab hosts only, bounded loops, no live indicators ---
  const allSims = pl.MALWARE_SIMS.map((s) => s.code).join("\n");
  const urls = allSims.match(/[a-z]+:\/\/[^\s"'`]+/gi) || [];
  const badHosts = urls.filter((u) => !/\/\/[^\s/]*\.(invalid|test|lab)\b/i.test(u) && !/169\.254\.169\.254/.test(u) && !/data:/.test(u));
  check("every URL is lab-only (.invalid/.test/.lab)", badHosts.length === 0, badHosts.join(", "));
  check("bounded loops present", /MAX_ITER/.test(allSims));
  check("no eval executed", !/^\s*eval\(/m.test(allSims) && /never executed/.test(allSims));
  check("no persistence APIs", !/localStorage\.setItem\("autostart|chrome\.runtime|BOOT_COMPLETED/.test(allSims));

  // --- sims are DETECTABLE through the real RE pipeline (calibration) ---
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pl-lab-"));
  const entries = pl.MALWARE_SIMS.map((s) => ({ name: `assets/${s.id}.js`, data: Buffer.from(s.code, "utf8") }));
  const zip = zipWrite(entries);
  const tri = analyzeBuffer(zip);
  const found = new Set([...(tri.indicators.suspicious || []), ...(tri.indicators.secrets || []), ...(tri.indicators.urls || [])]);
  for (const s of pl.MALWARE_SIMS) {
    const missed = s.expectDetected.filter((label) => !found.has(label));
    check(`${s.id} detected by RE triage`, missed.length === 0, missed.length ? `missed: ${missed.join(",")} got: ${[...found].join("|").slice(0, 120)}` : s.expectDetected.join(","));
  }
  check("RE triage flags high interest", tri.highInterest === true, tri.verdict || "");

  // --- injection round-trip through the APK builder ---
  const jsFile = path.join(tmp, "app.js");
  fs.writeFileSync(jsFile, "console.log('lab target');\n");
  const inj = injectArtifact(jsFile, ["trojan-sim", "rat-sim", "cryptojacker-sim"], tmp);
  check("injectArtifact reports 3 injections", inj.injected.length === 3, JSON.stringify(inj.injected));
  check("triage detects injected markers", inj.triage.detected.length >= 3, `detected=${JSON.stringify(inj.triage.detected)} missed=${JSON.stringify(inj.triage.missed)}`);
  check("injected output exists", fs.existsSync(inj.outPath));
  const outText = fs.readFileSync(inj.outPath, "utf8");
  check("output carries sim markers", outText.includes("labscan_inject_marker") && outText.includes("LabRatSim") && outText.includes("stratum+tcp://pool.lab.invalid"));

  // --- lab package on disk ---
  const pkg = pl.buildLabPackage(path.join(tmp, "labscan-lab"));
  check("lab package writes files", pkg.files.length >= 10 + 10 * 5 + 12, String(pkg.files.length));
  check("lab package has README + index", fs.existsSync(path.join(pkg.dir, "README.txt")) && fs.existsSync(path.join(pkg.dir, "index.json")));
  check("index records sims", pkg.index.sims === 12 && pkg.index.payloads === 10);

  console.log("");
  return { pass, fail };
};
