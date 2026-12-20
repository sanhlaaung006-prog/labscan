// Tests for src/certintel.ts + src/tlsdeep.ts
const { runCertIntel, CERTINTEL_CHECKS } = require("../dist/certintel.js");
const { runTlsDeep, TLSDEEP_CHECKS } = require("../dist/tlsdeep.js");

const base = { target: "shop.lab.test", host: "shop.lab.test", authorised: true, effort: 2 };

module.exports = async function run() {
  let pass = 0, fail = 0;
  const check = (name, cond, extra = "") => {
    console.log(`${cond ? "PASS" : "FAIL"}  ${name}${extra ? "  — " + extra : ""}`);
    cond ? pass++ : fail++;
  };

  check("certintel has 2 checks", CERTINTEL_CHECKS.length === 2);
  check("tlsdeep has 1 check", TLSDEEP_CHECKS.length === 1);

  const expired = await runCertIntel({
    ...base,
    tlsProbe: async () => ({ subject: "shop.lab.test", issuer: "R3", validFrom: "2020-01-01", validTo: "2021-01-01", subjectaltname: "DNS:shop.lab.test, DNS:api.shop.lab.test", bits: 2048, sigAlg: "sha256WithRSAEncryption" }),
  });
  check("expired cert is FAIL", expired.results.some((r) => r.sev === "FAIL" && /EXPIRED/.test(r.detail)));
  check("SAN recon lists related hosts", expired.results.some((r) => r.title === "SAN hostname recon" && /api\.shop\.lab\.test/.test(r.detail)));

  const weak = await runCertIntel({
    ...base,
    tlsProbe: async () => ({ subject: "shop.lab.test", issuer: "shop.lab.test", validFrom: "2026-01-01", validTo: "2027-01-01", bits: 1024, sigAlg: "sha1WithRSAEncryption" }),
  });
  check("self-signed + weak key warned", weak.results.some((r) => r.title === "Certificate trust" && r.sev === "WARN" && /self-signed/.test(r.detail) && /1024/.test(r.detail) && /sha1/.test(r.detail)));

  const good = await runCertIntel({
    ...base,
    tlsProbe: async () => ({ subject: "shop.lab.test", issuer: "R3", validFrom: "2026-09-01", validTo: "2027-06-01", subjectaltname: "DNS:shop.lab.test", bits: 2048, sigAlg: "sha256WithRSAEncryption" }),
  });
  check("valid cert passes", good.results.some((r) => r.title === "Certificate validity" && r.sev === "PASS"));

  const noTls = await runCertIntel({ ...base, tlsProbe: async () => null });
  check("no TLS stays INFO", noTls.results.every((r) => r.sev === "INFO"));

  // tlsdeep
  const old = await runTlsDeep({
    ...base,
    versionProbe: async (h, p, s, v) => v === "TLSv1" || v === "TLSv1.2",
  });
  check("TLS1.0 acceptance is WARN", old.results.some((r) => r.sev === "WARN" && /TLSv1 still negotiated/.test(r.detail)));
  check("matrix row present", old.results.some((r) => r.title === "TLS protocol versions" && /TLSv1\.3=no/.test(r.detail)));

  const modern = await runTlsDeep({
    ...base,
    versionProbe: async (h, p, s, v) => v === "TLSv1.2" || v === "TLSv1.3",
  });
  check("modern-only passes", modern.results.some((r) => r.title === "Deprecated TLS accepted" && r.sev === "PASS"));

  console.log("");
  return { pass, fail };
};
