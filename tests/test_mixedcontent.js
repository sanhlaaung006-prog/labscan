// Tests for src/mixedcontent.ts
const { runMixedContent } = require("../dist/mixedcontent.js");

const base = { baseUrl: "https://shop.lab.test", target: "shop.lab.test", authorised: true, effort: 2 };

module.exports = async function run() {
  let pass = 0, fail = 0;
  const check = (name, cond, extra = "") => {
    console.log(`${cond ? "PASS" : "FAIL"}  ${name}${extra ? "  — " + extra : ""}`);
    cond ? pass++ : fail++;
  };

  const dirty = await runMixedContent({
    ...base,
    fetchLike: async () => ({
      status: 200,
      headers: {},
      body: '<script src="http://cdn.old/lib.js"></script><iframe src="http://frame.test/x"></iframe><form action="http://shop.test/pay"></form><img src="http://img.test/a.png">',
    }),
  });
  check("active script is WARN", dirty.results.some((r) => /active/.test(r.title) && r.sev === "WARN"));
  check("insecure form action is WARN", dirty.results.some((r) => /Insecure form action/.test(r.title) && r.sev === "WARN"));
  check("passive content is INFO", dirty.results.some((r) => /passive/.test(r.title) && r.sev === "INFO"));

  const clean = await runMixedContent({
    ...base,
    fetchLike: async () => ({ status: 200, headers: {}, body: '<script src="/app.js"></script><img src="https://cdn.test/a.png">' }),
  });
  check("clean https page passes", clean.results.length === 1 && clean.results[0].sev === "PASS");

  const httpPage = await runMixedContent({ ...base, baseUrl: "http://shop.lab.test", fetchLike: async () => ({ status: 0, headers: {}, body: "" }) });
  check("http page is INFO", httpPage.results[0].sev === "INFO" && /not served over HTTPS/.test(httpPage.results[0].detail));

  console.log("");
  return { pass, fail };
};
