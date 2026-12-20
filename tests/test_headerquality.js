// Tests for src/headerquality.ts
const { runHeaderQuality, HEADERQUALITY_CHECKS } = require("../dist/headerquality.js");

const base = { baseUrl: "https://shop.lab.test", target: "shop.lab.test", authorised: true, effort: 2 };

module.exports = async function run() {
  let pass = 0, fail = 0;
  const check = (name, cond, extra = "") => {
    console.log(`${cond ? "PASS" : "FAIL"}  ${name}${extra ? "  — " + extra : ""}`);
    cond ? pass++ : fail++;
  };

  check("3 checks registered", HEADERQUALITY_CHECKS.length === 3);

  const weak = await runHeaderQuality({
    ...base,
    fetchLike: async () => ({
      status: 200,
      headers: {
        "content-security-policy": "script-src 'unsafe-inline' 'unsafe-eval' *",
        "strict-transport-security": "max-age=300",
        "set-cookie": "sess=1; Path=/",
      },
      body: "",
    }),
  });
  const csp = weak.results.find((r) => r.title === "CSP strength");
  check("unsafe-inline/eval/wildcard flagged", csp.sev === "WARN" && /unsafe-inline/.test(csp.detail) && /unsafe-eval/.test(csp.detail) && /wildcard/.test(csp.detail), csp.detail);
  check("missing object-src/base-uri flagged", /object-src/.test(csp.detail) && /base-uri/.test(csp.detail));
  const hsts = weak.results.find((r) => r.title === "HSTS durability");
  check("short max-age flagged", hsts.sev === "WARN" && /30 days/.test(hsts.detail));
  const ck = weak.results.find((r) => r.title === "Cookie flag depth");
  check("bare cookie flagged", ck.sev === "WARN" && /HttpOnly/.test(ck.detail));

  const strong = await runHeaderQuality({
    ...base,
    fetchLike: async () => ({
      status: 200,
      headers: {
        "content-security-policy": "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
        "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
        "set-cookie": "sess=1; HttpOnly; Secure; SameSite=Lax",
      },
      body: "",
    }),
  });
  check("strong headers pass", strong.results.every((r) => r.sev === "PASS"), JSON.stringify(strong.results.map((r) => [r.title, r.sev])));

  const none = await runHeaderQuality({ ...base, fetchLike: async () => ({ status: 200, headers: {}, body: "" }) });
  check("absent headers stay INFO", none.results.every((r) => r.sev !== "WARN" && r.sev !== "FAIL"));

  console.log("");
  return { pass, fail };
};
