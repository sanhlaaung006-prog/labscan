// Tests for src/dirlisting.ts
const { runDirListing } = require("../dist/dirlisting.js");

const base = { baseUrl: "https://shop.lab.test", target: "shop.lab.test", authorised: true, effort: 2 };

module.exports = async function run() {
  let pass = 0, fail = 0;
  const check = (name, cond, extra = "") => {
    console.log(`${cond ? "PASS" : "FAIL"}  ${name}${extra ? "  — " + extra : ""}`);
    cond ? pass++ : fail++;
  };

  const sensitive = await runDirListing({
    ...base,
    fetchLike: async (url) => {
      if (/\/backup\/$/.test(url)) return { status: 200, headers: {}, body: '<html><title>Index of /backup/</title><a href="db.sql">db.sql</a><a href="site.zip">site.zip</a></html>' };
      return { status: 404, headers: {}, body: "" };
    },
  });
  check("listing with sensitive names is FAIL", sensitive.results.some((r) => r.sev === "FAIL" && /sensitive/.test(r.detail)), JSON.stringify(sensitive.results));

  const listing = await runDirListing({
    ...base,
    fetchLike: async (url) => {
      if (/\/images\/$/.test(url)) return { status: 200, headers: {}, body: '<h1>Index of /images/</h1><a href="a.png">a.png</a>' };
      return { status: 404, headers: {}, body: "" };
    },
  });
  check("plain listing is WARN", listing.results.some((r) => r.sev === "WARN" && /\/images\//.test(r.detail)));

  const clean = await runDirListing({ ...base, fetchLike: async () => ({ status: 404, headers: {}, body: "" }) });
  check("no listings passes", clean.results[0].sev === "PASS");

  console.log("");
  return { pass, fail };
};
