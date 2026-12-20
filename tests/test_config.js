// Tests for src/config.ts (sanitizeConfig) + src/net.ts request policy.
const { sanitizeConfig, DEFAULT_CONFIG } = require("../dist/config.js");
const net = require("../dist/net.js");

module.exports = async function run() {
  let pass = 0, fail = 0;
  const check = (name, cond, extra = "") => {
    console.log(`${cond ? "PASS" : "FAIL"}  ${name}${extra ? "  — " + extra : ""}`);
    cond ? pass++ : fail++;
  };

  // --- config sanitisation ---
  const c1 = sanitizeConfig({
    userAgent: "  MyLabAgent/2  ", requestDelayMs: 250, scanPorts: "22,80,443", scanScope: "lab.test",
    notifyDone: true, textScale: "large", autoDownloadFormat: "both",
    techFingerprint: false, toolsDefaultOpen: true, defaultHackMode: "aggressive",
    requestDelayMsExtra: "ignore",
  });
  check("userAgent trimmed", c1.userAgent === "MyLabAgent/2");
  check("requestDelayMs kept", c1.requestDelayMs === 250);
  check("scanPorts kept", c1.scanPorts === "22,80,443");
  check("scanScope kept", c1.scanScope === "lab.test");
  check("notifyDone bool", c1.notifyDone === true);
  check("textScale enum", c1.textScale === "large");
  check("autoDownloadFormat enum", c1.autoDownloadFormat === "both");
  check("tool bool accepted", c1.techFingerprint === false);
  check("hack mode enum", c1.defaultHackMode === "aggressive");

  const c2 = sanitizeConfig({ requestDelayMs: 99999, textScale: "gigantic", autoDownloadFormat: "pdf", defaultHackMode: "yolo", userAgent: "x".repeat(500) });
  check("delay clamped to 5000", c2.requestDelayMs === 5000);
  check("bad enums rejected", c2.textScale === DEFAULT_CONFIG.textScale && c2.autoDownloadFormat === DEFAULT_CONFIG.autoDownloadFormat && c2.defaultHackMode === DEFAULT_CONFIG.defaultHackMode);
  check("userAgent sliced", c2.userAgent.length === 200);

  const c3 = sanitizeConfig(null);
  check("null input yields defaults", c3.userAgent === "" && c3.scanScope === "" && c3.notifyDone === false);

  // --- net request policy ---
  check("setRequestGap/getter", (net.setRequestGap(120), net.requestGap() === 120));
  check("gap clamped", (net.setRequestGap(99999), net.requestGap() === 5000), String(net.requestGap()));
  net.setRequestGap(0);
  check("setUserAgent/getter", (net.setUserAgent("LabTest/1"), net.userAgent() === "LabTest/1"));
  net.setUserAgent("");

  // gap timing + UA header via monkeypatched fetch
  const realFetch = global.fetch;
  const stamps = [];
  const seenUa = [];
  global.fetch = async (url, init) => {
    stamps.push(Date.now());
    seenUa.push(init && init.headers ? new Map(init.headers).get("user-agent") || init.headers.get?.("user-agent") : null);
    return { status: 200, headers: { get: () => null, forEach: () => {} }, text: async () => "", json: async () => ({}) };
  };
  try {
    net.setRequestGap(150);
    net.setUserAgent("GapProbe/9");
    await net.proxyFetch("http://a.test/1");
    await net.proxyFetch("http://a.test/2");
    const elapsed = stamps[1] - stamps[0];
    check("requests are spaced by the gap", elapsed >= 140, `${elapsed}ms`);
    check("default UA applied", String(seenUa[0]).includes("GapProbe/9"), String(seenUa[0]));
  } finally {
    global.fetch = realFetch;
    net.setRequestGap(0);
    net.setUserAgent("");
  }

  console.log("");
  return { pass, fail };
};
