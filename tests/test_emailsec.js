// Tests for src/emailsec.ts
const { runEmailSec, EMAILSEC_CHECKS } = require("../dist/emailsec.js");

const base = { domain: "lab.test", target: "lab.test", authorised: true, effort: 2 };

function fakeDns({ txt = {}, mx = [] }) {
  return {
    resolveTxt: async (n) => {
      if (txt[n]) return txt[n].map((t) => [t]);
      throw new Error("ENODATA");
    },
    resolveMx: async () => mx,
  };
}

module.exports = async function run() {
  let pass = 0, fail = 0;
  const check = (name, cond, extra = "") => {
    console.log(`${cond ? "PASS" : "FAIL"}  ${name}${extra ? "  — " + extra : ""}`);
    cond ? pass++ : fail++;
  };

  check("5 checks registered", EMAILSEC_CHECKS.length === 5);
  check("smtp probe is mutating", EMAILSEC_CHECKS.find((c) => c.id === "email.smtp-probe").mutating === true);

  const missing = await runEmailSec({ ...base, dnsLike: fakeDns({}) });
  check("no SPF is WARN", missing.results.some((r) => r.title === "SPF policy" && r.sev === "WARN"));
  check("no DMARC is WARN", missing.results.some((r) => r.title === "DMARC policy" && r.sev === "WARN"));
  check("DKIM absence is INFO", missing.results.some((r) => r.title === "DKIM selectors" && r.sev === "INFO"));

  const weak = await runEmailSec({
    ...base,
    dnsLike: fakeDns({ txt: { "lab.test": ["v=spf1 +all"], "_dmarc.lab.test": ["v=DMARC1; p=none"] } }),
  });
  check("+all SPF is WARN", weak.results.some((r) => r.title === "SPF policy" && r.sev === "WARN" && /\+all/.test(r.detail)));
  check("p=none DMARC is WARN", weak.results.some((r) => r.title === "DMARC policy" && r.sev === "WARN" && /p=none/.test(r.detail)));

  const strong = await runEmailSec({
    ...base,
    dnsLike: fakeDns({
      txt: {
        "lab.test": ["v=spf1 -all"],
        "_dmarc.lab.test": ["v=DMARC1; p=reject; rua=mailto:d@lab.test"],
        "google._domainkey.lab.test": ["v=DKIM1; p=abc"],
      },
      mx: [{ exchange: "mx.lab.test", priority: 10 }],
    }),
  });
  check("-all SPF passes", strong.results.some((r) => r.title === "SPF policy" && r.sev === "PASS"));
  check("p=reject DMARC passes", strong.results.some((r) => r.title === "DMARC policy" && r.sev === "PASS"));
  check("DKIM found passes", strong.results.some((r) => r.title === "DKIM selectors" && r.sev === "PASS" && /google/.test(r.detail)));
  check("MX inventory lists receiver", strong.results.some((r) => r.title === "MX inventory" && /mx\.lab\.test/.test(r.detail)));

  // open relay
  const relay = await runEmailSec({
    ...base,
    dnsLike: fakeDns({ txt: {}, mx: [{ exchange: "mx.lab.test", priority: 10 }] }),
    smtpLike: async () => ({
      send: async (line) => {
        if (/^EHLO/.test(line)) return "250-mx.lab.test Hello";
        if (/^VRFY/.test(line)) return "250 root";
        if (/^MAIL/.test(line)) return "250 OK";
        if (/^RCPT/.test(line)) return "250 Accepted";
        return "";
      },
      close() {},
    }),
  });
  check("open relay is FAIL", relay.results.some((r) => r.sev === "FAIL" && /Open mail relay/.test(r.title)));
  check("VRFY enabled is WARN", relay.results.some((r) => r.sev === "WARN" && /VRFY/.test(r.title)));

  const refused = await runEmailSec({
    ...base,
    dnsLike: fakeDns({ txt: {}, mx: [] }),
    smtpLike: async () => ({
      send: async (line) => (/^RCPT/.test(line) ? "550 no" : /^MAIL/.test(line) ? "250 OK" : "250 hi"),
      close() {},
    }),
  });
  check("refused relay passes", refused.results.some((r) => /Open mail relay/.test(r.title) && r.sev === "PASS"));

  const unauth = await runEmailSec({
    ...base,
    authorised: false,
    dnsLike: fakeDns({ txt: {}, mx: [] }),
    smtpLike: async () => { throw new Error("must not be called"); },
  });
  check("unauthorised skips the SMTP probe", !unauth.results.some((r) => /SMTP/.test(r.title)));

  console.log("");
  return { pass, fail };
};
