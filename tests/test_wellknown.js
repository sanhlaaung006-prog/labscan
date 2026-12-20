// Tests for src/wellknown.ts
const { runWellKnown, WELLKNOWN_CHECKS } = require("../dist/wellknown.js");

const base = { baseUrl: "https://shop.lab.test", target: "shop.lab.test", authorised: true, effort: 2 };

module.exports = async function run() {
  let pass = 0, fail = 0;
  const check = (name, cond, extra = "") => {
    console.log(`${cond ? "PASS" : "FAIL"}  ${name}${extra ? "  — " + extra : ""}`);
    cond ? pass++ : fail++;
  };

  check("2 checks registered", WELLKNOWN_CHECKS.length === 2);

  const valid = await runWellKnown({
    ...base,
    fetchLike: async (url) => {
      if (/security\.txt$/.test(url) && /.well-known/.test(url)) return { status: 200, headers: {}, body: `Contact: mailto:sec@lab.test\nExpires: 2030-01-01T00:00:00.000Z\nPolicy: https://lab.test/policy` };
      if (/robots\.txt$/.test(url)) return { status: 200, headers: {}, body: "User-agent: *\nDisallow: /admin\nDisallow: /images\n" };
      return { status: 404, headers: {}, body: "" };
    },
  });
  check("valid security.txt passes", valid.results.some((r) => r.title.startsWith("security.txt") && r.sev === "PASS"));
  check("sensitive robots paths warned", valid.results.some((r) => /robots\.txt advertises sensitive/.test(r.title) && r.sev === "WARN"));

  const expired = await runWellKnown({
    ...base,
    fetchLike: async (url) => {
      if (/security\.txt$/.test(url)) return { status: 200, headers: {}, body: "Contact: mailto:sec@lab.test\nExpires: 2020-01-01T00:00:00.000Z" };
      return { status: 404, headers: {}, body: "" };
    },
  });
  check("expired security.txt is WARN", expired.results.some((r) => r.sev === "WARN" && /expired/.test(r.detail)));

  const none = await runWellKnown({ ...base, fetchLike: async () => ({ status: 404, headers: {}, body: "" }) });
  check("nothing published stays INFO", none.results.every((r) => r.sev === "INFO"));

  const sitemap = await runWellKnown({
    ...base,
    fetchLike: async (url) => {
      if (/sitemap\.xml$/.test(url)) return { status: 200, headers: {}, body: "<urlset><loc>https://shop.lab.test/a</loc><loc>https://other.test/b</loc></urlset>" };
      return { status: 404, headers: {}, body: "" };
    },
  });
  check("foreign sitemap hosts warned", sitemap.results.some((r) => /foreign/.test(r.title) && r.sev === "WARN"));

  console.log("");
  return { pass, fail };
};
