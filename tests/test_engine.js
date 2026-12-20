// Unit tests for src/engine.ts (execution architecture).
const engine = require("../dist/engine.js");
const fs = require("node:fs");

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
  const os = require("node:os");
  const path = require("node:path");
  const tmp = path.join(os.tmpdir(), "labscan-ev-test.json");
  process.env.LABSCAN_EVIDENCE = tmp;

  // profiles
  check("profile fast at effort 1", engine.profileForEffort(1) === "fast");
  check("profile balanced at effort 2", engine.profileForEffort(2) === "balanced");
  check("profile deep at effort 3", engine.profileForEffort(3) === "deep");

  // runner: ok results, error isolation, concurrency
  const specs = [
    { id: "t.ok", category: "T", title: "ok", run: async () => [{ sev: "PASS", title: "a", detail: "b" }] },
    { id: "t.err", category: "T", title: "err", run: async () => { throw new Error("boom"); } },
    { id: "t.mut", category: "T", title: "mut", mutating: true, run: async () => [{ sev: "FAIL", title: "m", detail: "d" }] },
  ];
  const out = await engine.runChecks(specs, {}, { authorised: false, concurrency: 2, engineName: "test" });
  check("runner executes ok check", out.results.length === 1 && out.results[0].checkId === "t.ok");
  check("runner isolates errors", out.errors === 1 && out.ran === 1);
  check("runner skips mutating when unauthorised", out.skipped === 1);
  const out2 = await engine.runChecks(specs, {}, { authorised: true, concurrency: 2, engineName: "test" });
  check("runner runs mutating when authorised", out2.results.some((r) => r.checkId === "t.mut"));

  // execution log
  const log = engine.getExecLog();
  check("exec log records outcomes", log.some((l) => l.checkId === "t.err" && l.outcome === "error") && log.some((l) => l.outcome === "skipped"));

  // evidence: redaction
  const rec = engine.saveEvidence({
    engine: "test", checkId: "t.ok", target: "http://x/", severity: "FAIL",
    summary: "cred leak",
    request: { method: "POST", url: "http://x/login", headers: { Authorization: "Bearer supersecretvalue1234", "User-Agent": "t" }, body: "username=a&password=hunter2" },
    response: { status: 200, headers: { "set-cookie": "session=abc" }, bodyExcerpt: "ok" },
    steps: ["step 1"], expectation: "reject",
  });
  check("evidence saved", rec.id.startsWith("ev-"));
  const loaded = engine.loadEvidence();
  const got = loaded.find((e) => e.id === rec.id);
  check("evidence persisted", !!got);
  check("auth header redacted", got && got.request.headers.authorization === "[redacted]", got && got.request.headers.authorization);
  check("password body redacted", got && /redacted/.test(got.request.body), got && got.request.body);
  check("cookie header redacted", got && got.response.headers["set-cookie"] === "[redacted]");
  check("plain headers kept", got && got.request.headers["user-agent"] === "t");

  // exportTestCase
  const doc = JSON.parse(engine.exportTestCase(got));
  check("repro test case format", doc.format === "labscan-repro/1" && doc.steps.length === 1 && doc.request.method === "POST");
  check("test case has expectation", typeof doc.expectation === "string" && doc.expectation.length > 0);

  // target allowlist
  check("targetKey normalises", engine.targetKey("Example.COM:8443/x") === "http://example.com:8443");
  check("targetKey https default port", engine.targetKey("https://a.b") === "https://a.b:443");
  check("empty allowlist allows", engine.isAuthorisedTarget("http://any/", []));
  check("allowlist match", engine.isAuthorisedTarget("http://lab.local:8080/app", ["LAB.LOCAL:8080"]));
  check("allowlist miss", !engine.isAuthorisedTarget("http://other/", ["lab.local"]));

  // clear
  engine.clearEvidence();
  check("evidence cleared", engine.loadEvidence().length === 0);
  delete process.env.LABSCAN_EVIDENCE;
  try { fs.rmSync(tmp, { force: true }); } catch {}

  return tally();
};
