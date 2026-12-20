// Tests for src/techfingerprint.ts
const { runTechFingerprint, TECHFINGERPRINT_CHECKS } = require("../dist/techfingerprint.js");

const base = { baseUrl: "https://shop.lab.test", target: "shop.lab.test", authorised: true, effort: 2 };

module.exports = async function run() {
  let pass = 0, fail = 0;
  const check = (name, cond, extra = "") => {
    console.log(`${cond ? "PASS" : "FAIL"}  ${name}${extra ? "  — " + extra : ""}`);
    cond ? pass++ : fail++;
  };

  check("2 checks registered", TECHFINGERPRINT_CHECKS.length === 2);

  const withVersion = await runTechFingerprint({
    ...base,
    fetchLike: async () => ({
      status: 200,
      headers: { server: "nginx/1.14.2", "x-powered-by": "PHP/7.2.24", "set-cookie": "laravel_session=abc" },
      body: '<meta name="generator" content="WordPress 5.2.1"><script src="https://cdn.example.com/x.js"></script>',
    }),
  });
  const ver = withVersion.results.find((r) => r.title === "Version disclosure");
  check("version disclosure is WARN", ver && ver.sev === "WARN" && /nginx\/1\.14\.2/.test(ver.detail), JSON.stringify(ver));
  const stack = withVersion.results.find((r) => r.title === "Technology stack");
  check("detects nginx/php/laravel/wordpress", ["nginx", "PHP", "Laravel", "WordPress"].every((t) => stack.detail.includes(t)), stack.detail);
  const sri = withVersion.results.find((r) => r.title === "Subresource Integrity gaps");
  check("script without SRI is WARN", sri && sri.sev === "WARN");

  const clean = await runTechFingerprint({
    ...base,
    fetchLike: async () => ({ status: 200, headers: {}, body: "<html><p>hi</p></html>" }),
  });
  check("clean page: no version WARN", !clean.results.some((r) => r.title === "Version disclosure" && r.sev === "WARN"));
  check("clean page: PASS version row", clean.results.some((r) => r.title === "Version disclosure" && r.sev === "PASS"));

  const dead = await runTechFingerprint({ ...base, fetchLike: async () => ({ status: 0, headers: {}, body: "" }) });
  check("dead target handled", dead.results.every((r) => r.sev === "INFO"));

  console.log("");
  return { pass, fail };
};
