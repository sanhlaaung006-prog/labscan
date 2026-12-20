// Tests for src/dnssecurity.ts
const { runDnsSecurity, DNSSECURITY_CHECKS, buildQuery, encodeName } = require("../dist/dnssecurity.js");

const base = { target: "lab.test", domain: "lab.test", authorised: true, effort: 2 };

function fakeDns(ns) {
  return { resolveNs: async () => ns };
}

module.exports = async function run() {
  let pass = 0, fail = 0;
  const check = (name, cond, extra = "") => {
    console.log(`${cond ? "PASS" : "FAIL"}  ${name}${extra ? "  — " + extra : ""}`);
    cond ? pass++ : fail++;
  };

  check("2 checks registered", DNSSECURITY_CHECKS.length === 2);

  // packet craft
  const name = encodeName("lab.test");
  check("encodeName shape", name.toString("hex") === "036c6162047465737400" || name.equals(Buffer.concat([Buffer.from([3]), Buffer.from("lab"), Buffer.from([4]), Buffer.from("test"), Buffer.from([0])])), name.toString("hex"));
  const q = buildQuery(0x1234, "lab.test", 252, false);
  check("query header id/flags/qtype", q.readUInt16BE(0) === 0x1234 && q.readUInt16BE(2) === 0 && q.readUInt16BE(q.length - 4) === 252);

  // AXFR open: response with ANCOUNT >= 2
  const openResp = Buffer.alloc(20);
  openResp.writeUInt16BE(0x1a2b, 0);
  openResp.writeUInt16BE(0x8400, 2); // QR + AA
  openResp.writeUInt16BE(3, 6); // ANCOUNT 3
  const open = await runDnsSecurity({
    ...base,
    dnsLike: fakeDns(["ns1.lab.test."]),
    tcpProbe: async () => ({ ok: true, data: openResp }),
    udpProbe: async () => ({ ok: false, data: Buffer.alloc(0) }),
  });
  check("open AXFR is FAIL", open.results.some((r) => r.sev === "FAIL" && /Zone transfer/.test(r.title)), JSON.stringify(open.results));

  const refused = await runDnsSecurity({
    ...base,
    dnsLike: fakeDns(["ns1.lab.test.", "ns2.lab.test."]),
    tcpProbe: async () => ({ ok: true, data: (() => { const b = Buffer.alloc(12); b.writeUInt16BE(0x0005, 3); return b; })() }), // rcode REFUSED
    udpProbe: async () => ({ ok: false, data: Buffer.alloc(0) }),
  });
  check("refused AXFR passes", refused.results.some((r) => /Zone transfer/.test(r.title) && r.sev === "PASS"));

  // open resolver: RA set + answers
  const openRes = Buffer.alloc(20);
  openRes.writeUInt16BE(0x8180, 2); // QR RD RA
  openRes.writeUInt16BE(1, 6); // 1 answer
  const resolver = await runDnsSecurity({
    ...base,
    dnsLike: fakeDns([]),
    tcpProbe: async () => ({ ok: false, data: Buffer.alloc(0) }),
    udpProbe: async () => ({ ok: true, data: openRes }),
  });
  check("open resolver is WARN", resolver.results.some((r) => r.title === "Open resolver" && r.sev === "WARN"));

  const quiet = await runDnsSecurity({
    ...base,
    dnsLike: fakeDns([]),
    tcpProbe: async () => ({ ok: false, data: Buffer.alloc(0) }),
    udpProbe: async () => ({ ok: false, data: Buffer.alloc(0) }),
  });
  check("silent resolver passes", quiet.results.some((r) => r.title === "Open resolver" && r.sev === "PASS"));

  console.log("");
  return { pass, fail };
};
