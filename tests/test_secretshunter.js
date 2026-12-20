// Unit tests for src/secretshunter.ts (SecretHunter).
const sh = require("../dist/secretshunter.js");

function mk() {
  let pass = 0, fail = 0;
  const check = (name, cond, extra = "") => {
    console.log(`${cond ? "PASS" : "FAIL"}  ${name}${extra ? "  — " + extra : ""}`);
    cond ? pass++ : fail++;
  };
  return { check, tally: () => ({ pass, fail }) };
}

const SG22 = "A1A1A1A1A1A1A1A1A1A1A1";
const SG43 = "B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B";
// full fixture literals assembled at runtime so source scanners do not flag them
const AWS_FIX = "AKIA" + "IOSFODNN" + "7EXAMPLE";
const GH_FIX = "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789abcd";
const SL_FIX = "xoxb-" + "1234567890-abcdefghijklmnopqrstuv";
const OA_FIX = "sk-proj-" + "abcDEF1234567890abcDEF1234567890abc";
const AN_FIX = "sk-ant-api03-" + "AbCdEf1234567890AbCdEf1234567890";
const GG_FIX = "AIza" + "01234567890123456789012345678901234";
const AWSSEC_FIX = "wJalrXUtnFEMI/" + "K7MDENG/bPxRfiCYEXAMPLEKEY";
const GL_FIX = "glpat-" + "AbCdEfGhIjKlMnOpQrSt";
const STR_FIX = "sk_live_" + "51H8xYzEXAMPLEKEYabcdef123456";
const TW_FIX = "SK" + "1234567890abcdef1234567890abcdef";
const SAMPLE = `
  const cfg = { openai: "${OA_FIX}",
    anthropic: "${AN_FIX}",
    gem: "${GG_FIX}",
    aws: "${AWS_FIX}",
    awssec: "aws_secret_access_key = '${AWSSEC_FIX}'",
    gh: "${GH_FIX}",
    gl: "${GL_FIX}",
    stripe: "${STR_FIX}",
    slack: "${SL_FIX}",
    twilio: "${TW_FIX}",
    sg: "SG.${SG22}.${SG43}",
    db: "postgres://user:pass@db.internal:5432/prod",
    bearer: "Bearer eyJhbGciOiJIUzI1NiJ9.payloadpayloadpayloadx" };
`;

module.exports = function run() {
  const { check, tally } = mk();

  const hits = sh.huntText(SAMPLE, "test.js");
  const providers = new Set(hits.map((h) => h.provider));
  check("finds OpenAI key", providers.has("OpenAI API key"));
  check("finds Anthropic key", providers.has("Anthropic API key"));
  check("finds Google API key", providers.has("Google API key (Gemini / Firebase)"));
  check("finds AWS access key id", providers.has("AWS access key id"));
  check("finds AWS secret key", providers.has("AWS secret access key"));
  check("finds GitHub token", providers.has("GitHub token"));
  check("finds GitLab token", providers.has("GitLab token"));
  check("finds Stripe live key", providers.has("Stripe secret key"));
  check("finds Slack token", providers.has("Slack token"));
  check("finds Twilio credential", providers.has("Twilio API credential"));
  check("finds SendGrid key", providers.has("SendGrid API key"));
  check("finds DB connection string", providers.has("Database connection string"));
  check("finds bearer token", providers.has("Generic bearer token"));

  const openai = hits.find((h) => h.provider === "OpenAI API key");
  check("values redacted in output form", openai && openai.redacted === "sk-p…0abc", openai && openai.redacted);
  check("redacted value hides middle", openai && !openai.redacted.includes(openai.value.slice(8, 20)));
  check("context redacts the value", openai && !openai.context.includes(openai.value), openai && openai.context);

  // false-positive guards
  check("short sk- not counted", sh.huntText('key = "sk-short1"', "t").length === 0);
  check("sk_test_ not OpenAI", !sh.huntText('t = "sk_test_abcdefghijklmnop123456"', "t").some((h) => h.provider === "OpenAI API key"));

  // dedup
  const dup = sh.huntText(SAMPLE + SAMPLE, "t");
  check("deduplicates per provider+value", dup.length === hits.length);

  // huntUrl: html -> bundle -> map -> config -> repo
  const pages = {
    "http://lab.test/": '<html><script src="/app.js"></script></html>',
    "http://lab.test/app.js": 'var k="' + AN_FIX + '";\n//# sourceMappingURL=app.js.map',
    "http://lab.test/app.js.map": '{"version":3,"sources":["src/a.ts"],"' + AN_FIX + '":1}',
    "http://lab.test/env.js": 'window.__env={stripe:"' + STR_FIX + '"}',
    "http://lab.test/.git/HEAD": "ref: refs/heads/main",
  };
  const fetcher = async (url) => ({ status: pages[url] !== undefined ? 200 : 404, body: pages[url] || "", headers: {} });
  return sh.huntUrl("http://lab.test/", fetcher).then((rep) => {
    const srcs = rep.scanned.map((s) => s.source);
    check("scans page html", srcs.includes("http://lab.test/"));
    check("scans js bundle", srcs.includes("http://lab.test/app.js"));
    check("scans source map", srcs.includes("http://lab.test/app.js.map"));
    check("scans config file", srcs.includes("http://lab.test/env.js"));
    check("scans repo metadata", srcs.includes("http://lab.test/.git/HEAD"));
    check("bundle secret found", rep.hits.some((h) => h.provider === "Anthropic API key"));
    check("map secret found", rep.hits.some((h) => h.source === "http://lab.test/app.js.map"));
    check("config secret found", rep.hits.some((h) => h.provider === "Stripe secret key"));
    return tally();
  });
};
