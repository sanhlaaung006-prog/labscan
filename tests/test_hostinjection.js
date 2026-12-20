// Tests for src/hostinjection.ts
const { runHostInjection } = require("../dist/hostinjection.js");

const base = { baseUrl: "https://shop.lab.test", target: "shop.lab.test", authorised: true, effort: 2 };

module.exports = async function run() {
  let pass = 0, fail = 0;
  const check = (name, cond, extra = "") => {
    console.log(`${cond ? "PASS" : "FAIL"}  ${name}${extra ? "  — " + extra : ""}`);
    cond ? pass++ : fail++;
  };

  const redir = await runHostInjection({
    ...base,
    fetchLike: async (url, init) => {
      if (init && init.headers && init.headers["X-Forwarded-Host"]) return { status: 302, headers: { location: "https://poison.lab.test/reset" }, body: "" };
      return { status: 200, headers: {}, body: "ok" };
    },
  });
  check("poisoned redirect is FAIL", redir.results.some((r) => r.sev === "FAIL" && /X-Forwarded-Host/.test(r.detail)), JSON.stringify(redir.results));

  const reflect = await runHostInjection({
    ...base,
    fetchLike: async (url, init) => {
      if (init && init.headers && init.headers["X-Forwarded-Host"]) return { status: 200, headers: {}, body: '<a href="https://poison.lab.test/page">x</a><img src="https://poison.lab.test/a.png">' };
      return { status: 200, headers: {}, body: "ok" };
    },
  });
  check("reflected links are WARN", reflect.results.some((r) => r.sev === "WARN" && /×2/.test(r.detail)));

  const clean = await runHostInjection({ ...base, fetchLike: async () => ({ status: 200, headers: {}, body: "ok" }) });
  check("clean target passes", clean.results[0].sev === "PASS");

  console.log("");
  return { pass, fail };
};
