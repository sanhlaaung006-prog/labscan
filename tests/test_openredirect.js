// Tests for src/openredirect.ts
const { runOpenRedirect } = require("../dist/openredirect.js");

const base = { baseUrl: "https://shop.lab.test", target: "shop.lab.test", authorised: true, effort: 2 };

module.exports = async function run() {
  let pass = 0, fail = 0;
  const check = (name, cond, extra = "") => {
    console.log(`${cond ? "PASS" : "FAIL"}  ${name}${extra ? "  — " + extra : ""}`);
    cond ? pass++ : fail++;
  };

  const vuln = await runOpenRedirect({
    ...base,
    fetchLike: async (url) => {
      if (/redirect=/.test(url)) return { status: 302, headers: { location: "https://evil.lab.test/hook" }, body: "" };
      return { status: 200, headers: {}, body: "ok" };
    },
  });
  check("302 to evil host is FAIL", vuln.results.some((r) => r.sev === "FAIL" && /evil\.lab\.test/.test(r.detail)), JSON.stringify(vuln.results.map((r) => r.sev)));

  const jsRedir = await runOpenRedirect({
    ...base,
    fetchLike: async (url) => {
      if (/next=/.test(url)) return { status: 200, headers: {}, body: "<script>window.location='https://evil.lab.test/hook'</script>" };
      return { status: 200, headers: {}, body: "ok" };
    },
  });
  check("body-level redirect is FAIL", jsRedir.results.some((r) => r.sev === "FAIL" && /body-level/.test(r.detail)));

  const reflect = await runOpenRedirect({
    ...base,
    fetchLike: async (url) => {
      if (/url=/.test(url)) return { status: 200, headers: {}, body: "back to https://evil.lab.test/hook" };
      return { status: 200, headers: {}, body: "ok" };
    },
  });
  check("plain reflection is INFO", reflect.results.some((r) => /reflection/.test(r.title) && r.sev === "INFO"));
  check("no FAIL without redirect", !reflect.results.some((r) => r.sev === "FAIL"));

  const clean = await runOpenRedirect({ ...base, fetchLike: async () => ({ status: 200, headers: {}, body: "ok" }) });
  check("clean target passes", clean.results[0].sev === "PASS" && /30 parameter probes/.test(clean.results[0].detail));

  console.log("");
  return { pass, fail };
};
