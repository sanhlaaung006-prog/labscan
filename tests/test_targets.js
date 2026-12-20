// Unit tests for src/targets.ts (multi-target scope parsing).
const { parseTargets, expandCidr, MAX_TARGETS, MAX_PER_CIDR, targetLabel } = require("../dist/targets.js");

module.exports = async function run() {
  let pass = 0, fail = 0;
  const check = (name, cond, extra = "") => {
    console.log(`${cond ? "PASS" : "FAIL"}  ${name}${extra ? "  — " + extra : ""}`);
    cond ? pass++ : fail++;
  };

  // --- mixed scope text: URLs, domains, IPs, host:port, comments, blanks ---
  const scope = [
    "# engagement scope 2026-12",
    "https://lab.local/login",
    "example.com",
    "10.0.0.5",
    "10.0.0.5",                       // duplicate
    "db.lab.test:5432",
    "",                               // blank
    "EXAMPLE.COM",                    // case-duplicate
    "shop.internal",
  ].join("\n");
  const p = parseTargets(scope);
  check("parses 5 unique targets", p.targets.length === 5, p.targets.join(" | "));
  check("dedupes case-insensitively", !p.targets.includes("EXAMPLE.COM"));
  check("comments stripped", p.rejected.length === 0, JSON.stringify(p.rejected));
  check("keeps URL form", p.targets[0] === "https://lab.local/login");

  // --- comma-separated works too (CLI convenience) ---
  const c = parseTargets("a.lab.test,b.lab.test,192.168.1.1");
  check("comma-separated parsed", c.targets.length === 3, c.targets.join(","));

  // --- CIDR expansion with caps ---
  const cidr = parseTargets("10.0.0.0/28");
  check("/28 expands to 14 hosts", cidr.targets.length === 14, String(cidr.targets.length));
  check("network+broadcast skipped", cidr.targets[0] === "10.0.0.1" && cidr.targets[13] === "10.0.0.14");
  const big = parseTargets("10.0.0.0/24");
  check("/24 truncated to cap", big.targets.length === MAX_PER_CIDR, String(big.targets.length));
  check("truncation note emitted", big.notes.some((n) => /expanded to first/.test(n)), big.notes.join(";"));
  const huge = parseTargets("10.0.0.0/16");
  check("/16 rejected (below /24)", huge.targets.length === 0 && huge.rejected.length === 1, huge.rejected.map((r) => r.note).join(";"));
  check("expandCidr null on garbage", expandCidr("nope/24") === null && expandCidr("10.0.0.0/64") === null);

  // --- invalid tokens rejected with notes ---
  const bad = parseTargets("not a target!!\nhttp://ok.lab.test\n???");
  check("valid kept among invalid", bad.targets.length === 1 && bad.targets[0] === "http://ok.lab.test");
  check("invalids explained", bad.rejected.length === 2, JSON.stringify(bad.rejected));

  // --- total cap honoured ---
  const many = Array.from({ length: 100 }, (_, i) => `host${i}.lab.test`).join("\n");
  const capped = parseTargets(many);
  check("total cap enforced", capped.targets.length === MAX_TARGETS, String(capped.targets.length));
  check("overflow note emitted", capped.notes.some((n) => /dropped/.test(n)), capped.notes.join(";"));

  // --- labels for progress ---
  check("label multi", targetLabel("a.test", 1, 5) === "[2/5] a.test");
  check("label single", targetLabel("a.test", 0, 1) === "a.test");

  // --- empty input ---
  const empty = parseTargets("   \n # just a comment \n");
  check("empty input yields no targets", empty.targets.length === 0);

  console.log("");
  return { pass, fail };
};
