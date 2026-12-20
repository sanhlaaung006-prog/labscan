// Unit tests for src/attacks.ts (JWT forge, takeover, WAF evasion, basic-auth).
const { runAttacks, ATTACK_CHECKS } = require("../dist/attacks.js");
const { createHmac } = require("node:crypto");

function fakeFetch(map) {
  return async (url, init) => {
    for (const [re, fn] of map) {
      if (re.test(url)) return typeof fn === "function" ? fn(url, init) : fn;
    }
    return { status: 404, headers: {}, body: "" };
  };
}
function byTitle(outcome, title) {
  return outcome.results.filter((r) => r.title === title).map((r) => ({ sev: r.sev, detail: r.detail }));
}

function makeJwt(alg, secret) {
  const h = Buffer.from(JSON.stringify({ alg, typ: "JWT" })).toString("base64url");
  const p = Buffer.from(JSON.stringify({ sub: "lab", admin: true })).toString("base64url");
  if (alg === "none") return `${h}.${p}.`;
  const sig = createHmac("sha256", secret).update(`${h}.${p}`).digest("base64url");
  return `${h}.${p}.${sig}`;
}

module.exports = async function run() {
  let pass = 0, fail = 0;
  const check = (name, cond, extra = "") => {
    console.log(`${cond ? "PASS" : "FAIL"}  ${name}${extra ? "  — " + extra : ""}`);
    cond ? pass++ : fail++;
  };

  check("4 attack checks registered", ATTACK_CHECKS.length === 4);
  check("only basic-auth mutates", ATTACK_CHECKS.filter((c) => c.mutating).length === 1);

  const base = { baseUrl: "https://shop.lab.test", target: "shop.lab.test", host: "shop.lab.test", authorised: true, effort: 3 };

  // --- JWT: weak secret cracked ---
  const jwtWeak = makeJwt("HS256", "secret");
  const w1 = await runAttacks({ ...base, fetchLike: fakeFetch([[/$/, { status: 200, headers: {}, body: `localStorage.setItem("t","${jwtWeak}")` }]]) });
  const j1 = byTitle(w1, "JWT forge / weak secret");
  check("weak HS256 secret is FAIL", j1.some((x) => x.sev === "FAIL" && /weak secret "secret"/.test(x.detail)), JSON.stringify(j1));

  // --- JWT: alg=none ---
  const jwtNone = makeJwt("none", "");
  const w2 = await runAttacks({ ...base, fetchLike: fakeFetch([[/$/, { status: 200, headers: {}, body: `var t="${jwtNone}"` }]]) });
  check("alg=none is FAIL", byTitle(w2, "JWT forge / weak secret").some((x) => x.sev === "FAIL" && /alg=none/.test(x.detail)));

  // --- JWT: strong secret -> WARN, no false FAIL ---
  const jwtStrong = makeJwt("HS256", "a-very-long-lab-secret-nobody-guesses-42");
  const w3 = await runAttacks({ ...base, fetchLike: fakeFetch([[/$/, { status: 200, headers: {}, body: `var t="${jwtStrong}"` }]]) });
  const j3 = byTitle(w3, "JWT forge / weak secret");
  check("strong secret is WARN not FAIL", j3.some((x) => x.sev === "WARN") && !j3.some((x) => x.sev === "FAIL"), JSON.stringify(j3));

  // --- JWT: none present ---
  const w4 = await runAttacks({ ...base, fetchLike: fakeFetch([]) });
  check("no JWT -> INFO", byTitle(w4, "JWT forge / weak secret")[0].sev === "INFO");

  // --- takeover: dangling github.io CNAME with signature ---
  const t1 = await runAttacks({
    ...base, host: "dangling.lab.test", cname: "gone.github.io",
    fetchLike: fakeFetch([[new RegExp("^https://dangling\\.lab\\.test"), { status: 200, headers: {}, body: "There isn't a GitHub Pages site here." }]]),
  });
  const tk1 = byTitle(t1, "Subdomain takeover");
  check("dangling github.io is FAIL", tk1.some((x) => x.sev === "FAIL" && /GitHub Pages/.test(x.detail)), JSON.stringify(tk1));

  // --- takeover: claimed service -> PASS ---
  const t2 = await runAttacks({
    ...base, cname: "real.github.io",
    fetchLike: fakeFetch([[new RegExp("^https://"), { status: 200, headers: {}, body: "<html>welcome to the real site</html>" }]]),
  });
  check("claimed CNAME is PASS", byTitle(t2, "Subdomain takeover").some((x) => x.sev === "PASS"));

  // --- takeover: no cname -> PASS ---
  const t3 = await runAttacks({ ...base, fetchLike: fakeFetch([]) });
  check("no CNAME is PASS", byTitle(t3, "Subdomain takeover")[0].sev === "PASS");

  // --- WAF evasion: plain blocked, encoded variant reflects -> FAIL ---
  const waf = await runAttacks({
    ...base,
    fetchLike: fakeFetch([[new RegExp("/\\?"), (url) => {
      // WAF blocks the plain (single-encoded %3C) probe but misses case/double/JS-unicode forms
      const bypass = url.includes("%253C") || url.includes("LABSCAN") || url.includes("%5Cu003c");
      if (url.includes("labscan-evasion") && !bypass) return { status: 403, headers: {}, body: "Request blocked by WAF" };
      return { status: 200, headers: {}, body: "result: <labscan-evasion>" }; // encoded forms reflect
    }]]),
  });
  const wv = byTitle(waf, "WAF / filter evasion");
  check("evasion bypass is FAIL", wv.some((x) => x.sev === "FAIL" && /bypassed/.test(x.detail)), JSON.stringify(wv));

  // --- WAF evasion: no filtering -> INFO ---
  const waf2 = await runAttacks({ ...base, fetchLike: fakeFetch([[new RegExp("/\\?"), { status: 200, headers: {}, body: "echo" }]]) });
  check("no WAF -> INFO", byTitle(waf2, "WAF / filter evasion").some((x) => x.sev === "INFO"));

  // --- basic-auth: default pair accepted -> FAIL ---
  const ba = await runAttacks({
    ...base,
    fetchLike: fakeFetch([[new RegExp("/admin$"), (url, init) => {
      if (init && init.headers && init.headers.authorization === "Basic " + Buffer.from("admin:admin").toString("base64")) {
        return { status: 200, headers: {}, body: "admin panel" };
      }
      return { status: 401, headers: { "www-authenticate": 'Basic realm="lab"' }, body: "" };
    }]]),
  });
  const bv = byTitle(ba, "Default basic-auth credentials");
  check("default pair accepted is FAIL", bv.some((x) => x.sev === "FAIL" && /admin:admin/.test(x.detail)), JSON.stringify(bv));

  // --- basic-auth: all pairs refused -> PASS ---
  const ba2 = await runAttacks({
    ...base,
    fetchLike: fakeFetch([[new RegExp("/manager/html$"), { status: 401, headers: { "www-authenticate": 'Basic realm="tomcat"' }, body: "" }]]),
  });
  check("refused pairs are PASS", byTitle(ba2, "Default basic-auth credentials").some((x) => x.sev === "PASS"));

  // --- unauthorised run: mutating check skipped by engine ---
  const un = await runAttacks({ ...base, authorised: false, fetchLike: fakeFetch([[new RegExp("/admin$"), { status: 401, headers: { "www-authenticate": 'Basic realm="lab"' }, body: "" }]]) });
  check("unauthorised skips the login strike", !byTitle(un, "Default basic-auth credentials").some((x) => x.sev === "FAIL" && /accepts default/.test(x.detail)));

  console.log("");
  return { pass, fail };
};
