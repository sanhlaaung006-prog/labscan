// Unit tests for src/aianalyst.ts (AI offensive analyst).
const { analyse } = require("../dist/aianalyst.js");

module.exports = async function run() {
  let pass = 0, fail = 0;
  const check = (name, cond, extra = "") => {
    console.log(`${cond ? "PASS" : "FAIL"}  ${name}${extra ? "  — " + extra : ""}`);
    cond ? pass++ : fail++;
  };

  // --- clean findings: no chains, honest low-risk narrative ---
  const clean = analyse([
    { sev: "PASS", section: "DNS", title: "DNS resolves", detail: "A record found" },
    { sev: "INFO", section: "HTTP", title: "Server header", detail: "nginx" },
  ]);
  check("clean: no chains", clean.chains.length === 0);
  check("clean: low risk", clean.risk === 0 && clean.grade === "Low");
  check("clean: SOLID verdict", /VERDICT: SOLID/i.test(clean.lines.join(" ")));
  check("clean: has a next action", clean.nextActions.length >= 1);

  // --- credential + login -> replay chain ---
  const creds = analyse([
    { sev: "FAIL", section: "SecretHunter", title: "AWS access key id found in app.js", detail: "AKIA redacted" },
    { sev: "FAIL", section: "Brute force", title: "Lab login accepted admin:labpass123", detail: "tried 1" },
    { sev: "WARN", section: "HTTP", title: "Login form found", detail: "/admin/login" },
  ]);
  const names = creds.chains.map((c) => c.id);
  check("creds: credential-replay chain fires", names.includes("chain.credential-replay"), names.join(","));
  check("creds: risk reflects findings", creds.risk === 44 && creds.grade === "Moderate", `${creds.risk}/${creds.grade}`);
  check("creds: next actions mention rotation", creds.nextActions.some((a) => /rotate/i.test(a)));
  check("creds: chain has steps + remediation", creds.chains[0].steps.length >= 2 && creds.chains[0].remediation.length > 10);
  check("creds: summary lines present", creds.lines.length >= 2 && /attack chain/.test(creds.lines.join(" ")));
  check("creds: PENETRABLE verdict", /VERDICT: PENETRABLE/.test(creds.lines.join(" ")));
  const weak = analyse([{ sev: "WARN", section: "HTTP", title: "Missing header", detail: "csp" }]);
  check("warn-only: WEAK verdict", /VERDICT: WEAK/.test(weak.lines.join(" ")));
  const crit = analyse([{ sev: "FAIL", section: "Web exploitation", title: "Odd finding", detail: "no rule matched" }]);
  check("fail-no-chain: CRITICAL verdict", /VERDICT: CRITICAL/.test(crit.lines.join(" ")));

  // --- SQLi + database -> datastore chain ---
  const db = analyse([
    { sev: "FAIL", section: "Web exploitation", title: "SQL injection", detail: "error-based, /item?id=" },
    { sev: "INFO", section: "SecretHunter", title: "Database connection string", detail: "postgres://user:pass@db.internal" },
  ]);
  check("sqli: datastore chain fires", db.chains.some((c) => c.id === "chain.datastore-takeover"));
  check("sqli: no credential-replay without login evidence", !db.chains.some((c) => c.id === "chain.credential-replay"));

  // --- XSS + cookie -> session chain ---
  const xss = analyse([
    { sev: "FAIL", section: "Web exploitation", title: "Reflected XSS", detail: "q parameter reflects script" },
    { sev: "WARN", section: "HTTP", title: "Session cookie without HttpOnly", detail: "sid=" },
  ]);
  check("xss: session-hijack chain fires", xss.chains.some((c) => c.id === "chain.session-hijack"));

  // --- SSRF -> cloud chain ---
  const ssrf = analyse([
    { sev: "FAIL", section: "Cloud & infrastructure", title: "SSRF -> cloud metadata", detail: "169.254.169.254 reachable" },
  ]);
  check("ssrf: cloud chain fires", ssrf.chains.some((c) => c.id === "chain.cloud-credential-theft"));

  // --- single strong signal: .git exposure ---
  const git = analyse([
    { sev: "FAIL", section: "Exposure", title: ".git/HEAD exposed", detail: "ref: refs/heads/main" },
  ]);
  check(".git: source-disclosure chain fires", git.chains.some((c) => c.id === "chain.source-disclosure"));

  // --- chain ordering: top chain feeds the summary ---
  const multi = analyse([
    { sev: "FAIL", section: "SecretHunter", title: "token found", detail: "bearer" },
    { sev: "FAIL", section: "Brute force", title: "login ok", detail: "admin" },
    { sev: "FAIL", section: "Web exploitation", title: "GraphQL introspection enabled", detail: "__schema" },
    { sev: "WARN", section: "API testing", title: "IDOR pair", detail: "/api/user/1 -> /2" },
  ]);
  check("multi: multiple chains", multi.chains.length >= 3, String(multi.chains.length));
  check("multi: next actions recommend authorised run", /authorised/i.test(multi.nextActions.join(" ")));
  check("multi: lines cap the list", multi.lines.length <= 4);
  check("multi: every chain has verify + impact", multi.chains.every((c) => c.verify && c.impact && c.remediation));

  // --- confidence values are constrained ---
  check("confidence vocabulary", [...creds.chains, ...multi.chains].every((c) => ["high", "medium", "low"].includes(c.confidence)));

  console.log("");
  return { pass, fail };
};
