// Tests for src/errorhandling.ts
const { runErrorHandling } = require("../dist/errorhandling.js");

const base = { baseUrl: "https://shop.lab.test", target: "shop.lab.test", authorised: true, effort: 2 };

module.exports = async function run() {
  let pass = 0, fail = 0;
  const check = (name, cond, extra = "") => {
    console.log(`${cond ? "PASS" : "FAIL"}  ${name}${extra ? "  — " + extra : ""}`);
    cond ? pass++ : fail++;
  };

  const leaky = await runErrorHandling({
    ...base,
    fetchLike: async () => ({
      status: 500,
      headers: {},
      body: "Fatal error: Uncaught RuntimeException: boom in /var/www/app/index.php on line 42",
    }),
  });
  check("php error leak is WARN", leaky.results.some((r) => /PHP error/.test(r.title) && r.sev === "WARN"), JSON.stringify(leaky.results));
  check("path disclosure flagged", leaky.results.some((r) => /path disclosure/.test(r.title)));

  const debuggerOn = await runErrorHandling({
    ...base,
    fetchLike: async () => ({ status: 500, headers: {}, body: "Werkzeug Debugger — The debugger caught an exception in your application." }),
  });
  check("werkzeug debugger is FAIL", debuggerOn.results.some((r) => r.sev === "FAIL" && /Werkzeug/.test(r.title)));

  const clean = await runErrorHandling({
    ...base,
    fetchLike: async () => ({ status: 404, headers: {}, body: "<html><h1>Not found</h1></html>" }),
  });
  check("generic errors pass", clean.results.length === 1 && clean.results[0].sev === "PASS");

  const dead = await runErrorHandling({ ...base, fetchLike: async () => ({ status: 0, headers: {}, body: "" }) });
  check("dead target handled", dead.results[0].sev === "INFO");

  console.log("");
  return { pass, fail };
};
