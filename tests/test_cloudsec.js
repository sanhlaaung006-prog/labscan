// Unit tests for src/cloudsec.ts (cloud & infrastructure exposure suite).
const { runCloudSec, CLOUDSEC_CHECKS } = require("../dist/cloudsec.js");

function fakeFetch(map) {
  return async (url) => {
    for (const [re, resp] of map) {
      if (re.test(url)) return resp;
    }
    return { status: 404, headers: {}, body: "" };
  };
}

function sevByTitle(outcome, title) {
  return outcome.results.filter((r) => r.title === title).map((r) => r.sev);
}

module.exports = async function run() {
  let pass = 0, fail = 0;
  const check = (name, cond, extra = "") => {
    console.log(`${cond ? "PASS" : "FAIL"}  ${name}${extra ? "  — " + extra : ""}`);
    cond ? pass++ : fail++;
  };

  check("8 cloud checks registered", CLOUDSEC_CHECKS.length === 8);
  check("no mutating checks", CLOUDSEC_CHECKS.every((c) => !c.mutating));

  const base = { baseUrl: "https://shop.lab.test", target: "shop.lab.test", authorised: true, effort: 2 };

  // --- clean target: everything passes ---
  const clean = await runCloudSec({ ...base, fetchLike: fakeFetch([]) });
  const cleanFails = clean.results.filter((r) => r.sev === "FAIL");
  check("clean target produces no FAILs", cleanFails.length === 0, JSON.stringify(cleanFails.map((f) => f.title)));
  check("clean target emits PASS rows", clean.results.filter((r) => r.sev === "PASS").length >= 8);

  // --- SSRF -> metadata hit ---
  const ssrf = await runCloudSec({
    ...base,
    fetchLike: fakeFetch([[/169\.254\.169\.254/, { status: 200, headers: {}, body: '{"Code":"Amazon","AccessKeyId":"ASIATEST","iam/security-credentials/":true,"ami-lab":1}' }]]),
  });
  check("SSRF metadata hit is FAIL", sevByTitle(ssrf, "SSRF \u2192 cloud metadata").includes("FAIL"));
  check("SSRF evidence names the parameter", ssrf.results.some((r) => /parameter "url"/.test(r.detail)));

  // --- S3 public listing ---
  const s3 = await runCloudSec({
    ...base,
    fetchLike: fakeFetch([[/\.s3\.amazonaws\.com/, { status: 200, headers: {}, body: '<ListBucketResult><Key>dump.sql</Key></ListBucketResult>' }]]),
  });
  check("S3 listing is FAIL", sevByTitle(s3, "Public S3 bucket listing").includes("FAIL"));

  // --- GCS listing ---
  const gcs = await runCloudSec({
    ...base,
    fetchLike: fakeFetch([[/storage\.googleapis\.com/, { status: 200, headers: {}, body: '{"kind":"storage#objects","items":[{"name":"a"}]}' }]]),
  });
  check("GCS listing is FAIL", sevByTitle(gcs, "Public GCS bucket listing").includes("FAIL"));

  // --- Azure listing ---
  const az = await runCloudSec({
    ...base,
    fetchLike: fakeFetch([[/blob\.core\.windows\.net/, { status: 200, headers: {}, body: '<EnumerationResults><Blob><Name>ok</Name></Blob></EnumerationResults>' }]]),
  });
  check("Azure listing is FAIL", sevByTitle(az, "Public Azure blob listing").includes("FAIL"));

  // --- Firebase open ---
  const fb = await runCloudSec({
    ...base,
    fetchLike: fakeFetch([[/firebaseio\.com/, { status: 200, headers: {}, body: '{"users":{"lab":1}}' }]]),
  });
  check("Firebase open is FAIL", sevByTitle(fb, "Open Firebase database").includes("FAIL"));

  // --- K8s unauth ---
  const k8s = await runCloudSec({
    ...base,
    fetchLike: fakeFetch([[new RegExp(base.baseUrl + "/api$"), { status: 200, headers: {}, body: '{"kind":"APIVersions","versions":["v1"],"serverAddressByClientCIDRs":[]}' }]]),
  });
  check("K8s unauth is FAIL", sevByTitle(k8s, "Unauthenticated Kubernetes API").includes("FAIL"));

  // --- Docker unauth ---
  const dk = await runCloudSec({
    ...base,
    fetchLike: fakeFetch([[/\/containers\/json/, { status: 200, headers: {}, body: '[{"Id":"abc","Image":"nginx:latest"}]' }]]),
  });
  check("Docker unauth is FAIL", sevByTitle(dk, "Unauthenticated Docker API").includes("FAIL"));

  // --- cloud cred paths ---
  const cp = await runCloudSec({
    ...base,
    fetchLike: fakeFetch([[new RegExp("/\\.aws/credentials$"), { status: 200, headers: {}, body: "[default]\naws_access_key_id = LABTEST\n" }]]),
  });
  check("cred path exposure is FAIL", sevByTitle(cp, "Cloud credential file exposure").includes("FAIL"));

  // --- evidence carries detail ---
  check("results carry detail strings", clean.results.every((r) => typeof r.detail === "string" && r.detail.length > 0));

  console.log("");
  return { pass, fail };
};
