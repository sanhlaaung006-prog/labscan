// Test runner — executes every tests/test_*.js and prints a summary.
// Usage: npm run build && npm test   (or: node tests/run.js)

const { readdirSync } = require("node:fs");
const { join } = require("node:path");

const files = readdirSync(__dirname).filter((f) => /^test_.*\.js$/.test(f)).sort();
let pass = 0;
let fail = 0;

(async () => {
for (const f of files) {
  console.log(`\n=== ${f} ===`);
  try {
    const mod = require(join(__dirname, f));
    const fn = typeof mod === "function" ? mod : mod && typeof mod.run === "function" ? mod.run : null;
    if (fn) {
      const r = (await fn()) || { pass: 0, fail: 0 };
      pass += r.pass || 0;
      fail += r.fail || 0;
    } else {
      console.log("(no exported run() — module self-reported)");
    }
  } catch (e) {
    console.log(`FAIL  ${f} crashed: ${e && e.message ? e.message : e}`);
    fail++;
  }
}

console.log(`\n===========================\nTESTS: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
})();
