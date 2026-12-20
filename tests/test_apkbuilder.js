// Tests for src/apkbuilder.ts (zip core, web2apk/zip2apk, inject lab).
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const ab = require("../dist/apkbuilder.js");

function mk() {
  let pass = 0, fail = 0;
  const check = (name, cond, extra = "") => {
    console.log(`${cond ? "PASS" : "FAIL"}  ${name}${extra ? "  — " + extra : ""}`);
    cond ? pass++ : fail++;
  };
  return { check, tally: () => ({ pass, fail }) };
}

module.exports = async function run() {
  const { check, tally } = mk();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "labscope-apk-"));

  // --- zip roundtrip ---
  const data = Buffer.from("hello deflate world ".repeat(40));
  const entries = [
    { name: "a/b.txt", data },
    { name: "tiny.bin", data: Buffer.from([1, 2, 3]) },
    { name: "empty-ish.txt", data: Buffer.alloc(0) },
  ];
  const zipped = ab.zipWrite(entries);
  check("zip magic bytes", zipped.readUInt32LE(0) === 0x04034b50);
  const back = ab.zipRead(zipped);
  check("zip roundtrip entry count", back.length === 3, `got ${back.length}`);
  check("zip roundtrip data intact", back.find((e) => e.name === "a/b.txt").data.equals(data));
  check("zip roundtrip zero-length entry", back.some((e) => e.name === "empty-ish.txt"));

  // --- payload registry ---
  check("payload registry has 18 payloads (6 lab + 12 malware sims)", ab.INJECT_PAYLOADS.length === 18);
  check("payloadById works", ab.payloadById("beacon") && ab.payloadById("beacon").simulates.length > 0);

  // --- web2apk from inline html (auto healing + decisions + self-test) ---
  const res = await ab.buildApk(
    { kind: "html", html: "<html><head></head><body><script src='http://cdn.example/x.js'></script><h1>Lab</h1></body></html>" },
    { outDir: tmp, inject: ["beacon", "credential-sink", "sms-sink", "overlay", "dynamic-loader", "exfil-sim"] },
  );
  check("healing: viewport inserted", res.healing.some((h) => /viewport/.test(h.problem)));
  check("healing: title added", res.healing.some((h) => /title/.test(h.problem)));
  check("healing: cleartext refs flagged", res.healing.some((h) => /cleartext/.test(h.problem)));
  check("decision: package id derived", /^com\.labscope\.web/.test(res.packageId), res.packageId);
  check("decision: js enabled detected", res.decisions.some((d) => /JavaScript enabled/.test(d.decision)));
  check("decision: permissions reasoned", res.decisions.some((d) => /INTERNET/.test(d.decision) && d.reason.length > 0));
  check("project zip written", fs.existsSync(res.projectZip));
  check("webapp zip written", fs.existsSync(res.webappZip));
  const proj = ab.zipRead(fs.readFileSync(res.projectZip));
  const names = proj.map((e) => e.name);
  check("project has AndroidManifest", names.includes("app/src/main/AndroidManifest.xml"));
  check("project has MainActivity", names.some((n) => n.endsWith("MainActivity.java")));
  check("project has gradle files", names.includes("app/build.gradle") && names.includes("settings.gradle"));
  check("project has healed assets", names.includes("app/src/main/assets/index.html"));
  check("project has injected payload", names.some((n) => n.includes("labscan_inject/payload.js")));
  check("project has icon", names.some((n) => n.endsWith("ic_launcher.png")));
  const manifest = proj.find((e) => e.name === "AndroidManifest.xml" || e.name.endsWith("AndroidManifest.xml")).data.toString();
  check("manifest declares injected permissions", /SEND_SMS/.test(manifest) && /SYSTEM_ALERT_WINDOW/.test(manifest));
  check("manifest package id", manifest.includes(res.packageId));
  const idx = proj.find((e) => e.name === "app/src/main/assets/index.html").data.toString();
  check("healed index has viewport", /viewport/i.test(idx));
  check("healed index links payload", /labscan_inject\/payload\.js/.test(idx));
  check("javac verification ran clean", !res.decisions.some((d) => /javac verification FAILED/.test(d.decision)), res.decisions.filter((d) => /javac/.test(d.decision)).map((d) => d.decision).join("|"));
  check("self-test ran", res.selfTest.ran === true);
  check("self-test detects all markers", res.selfTest.detected === true, res.selfTest.detail);
  check("toolchain reported", typeof res.toolchain.javac === "boolean" && res.apkNote.length > 20);
  check("no fake apk produced", res.apkBuilt === false && res.apkPath === null);

  // --- zip2apk (site inside a zip, hostile extras dropped) ---
  const siteZip = path.join(tmp, "site.zip");
  fs.writeFileSync(siteZip, ab.zipWrite([
    { name: "site/index.html", data: Buffer.from("<html><head><title>Zip Site</title><meta name='viewport' content='width=device-width'></head><body>hi</body></html>") },
    { name: "site/style.css", data: Buffer.from("body{}") },
    { name: "site/evil.exe", data: Buffer.from("MZ fake") },
  ]));
  const res2 = await ab.buildApk({ kind: "zip", zipPath: siteZip }, { outDir: tmp, appName: "Zip App", packageId: "com.lab.zipapp" });
  check("zip2apk honours package id", res2.packageId === "com.lab.zipapp");
  check("zip2apk honours app name", res2.appName === "Zip App");
  const names2 = ab.zipRead(fs.readFileSync(res2.projectZip)).map((e) => e.name);
  check("zip2apk keeps web assets", names2.includes("app/src/main/assets/index.html") && names2.includes("app/src/main/assets/style.css"));
  check("zip2apk drops binaries", !names2.some((n) => /evil\.exe/.test(n)));
  check("zip2apk wraps folder prefix", names2.every((n) => !n.includes("site/index.html")));
  check("zip2apk self-test skipped without inject", res2.selfTest.ran === false);

  // --- inject lab on a JS artifact + RE test loop ---
  const jsFile = path.join(tmp, "sample.js");
  fs.writeFileSync(jsFile, "console.log('benign');\n");
  const inj = ab.injectArtifact(jsFile, ["credential-sink", "sms-sink", "overlay", "dynamic-loader"]);
  check("inject writes output next to source", fs.existsSync(inj.outPath));
  check("inject records payload ids", inj.injected.length === 4);
  check("inject triage flags artifact", inj.triage.highInterest === true);
  check("inject triage detects all markers", inj.triage.missed.length === 0, "missed: " + inj.triage.missed.join(","));

  // --- inject lab on an APK-like zip ---
  const fakeApk = path.join(tmp, "fake.apk");
  fs.writeFileSync(fakeApk, ab.zipWrite([
    { name: "AndroidManifest.xml", data: Buffer.from("binaryish AndroidManifest placeholder") },
    { name: "assets/index.html", data: Buffer.from("<html><body>app</body></html>") },
    { name: "classes.dex", data: Buffer.from("dex\n035") },
  ]));
  const inj2 = ab.injectArtifact(fakeApk, ["beacon"]);
  const outEntries = ab.zipRead(fs.readFileSync(inj2.outPath)).map((e) => e.name);
  check("apk inject adds payload under assets", outEntries.includes("assets/labscan_inject/payload.js"));
  check("apk inject patches index.html", ab.zipRead(fs.readFileSync(inj2.outPath)).find((e) => e.name === "assets/index.html").data.toString().includes("labscan_inject/payload.js"));
  check("apk inject preserves original entries", outEntries.includes("classes.dex"));
  check("apk inject triage detects beacon", inj2.triage.detected.includes("labscan-test.invalid"), inj2.triage.detected.join(","));

  fs.rmSync(tmp, { recursive: true, force: true });
  return tally();
};
