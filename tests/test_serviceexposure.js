// Tests for src/serviceexposure.ts
const { runServiceExposure, SERVICEEXPOSURE_CHECKS, SERVICE_PROBE_COUNT } = require("../dist/serviceexposure.js");

const base = { target: "db.lab.test", host: "db.lab.test", authorised: true, effort: 2 };

module.exports = async function run() {
  let pass = 0, fail = 0;
  const check = (name, cond, extra = "") => {
    console.log(`${cond ? "PASS" : "FAIL"}  ${name}${extra ? "  — " + extra : ""}`);
    cond ? pass++ : fail++;
  };

  check("10 service probes registered", SERVICE_PROBE_COUNT === 10 && SERVICEEXPOSURE_CHECKS.length === 10);
  check("all probes non-mutating", SERVICEEXPOSURE_CHECKS.every((c) => !c.mutating));

  const allClosed = await runServiceExposure({ ...base, tcpProbe: async () => ({ ok: false, open: false, data: Buffer.alloc(0) }), udpProbe: async () => ({ ok: false, data: Buffer.alloc(0) }) });
  check("closed ports all pass", allClosed.results.every((r) => r.sev === "PASS"), JSON.stringify(allClosed.results.map((r) => r.sev)));

  const redis = await runServiceExposure({
    ...base,
    tcpProbe: async (host, port) => (port === 6379 ? { ok: true, open: true, data: Buffer.from("+PONG\r\n") } : { ok: false, open: false, data: Buffer.alloc(0) }),
    udpProbe: async () => ({ ok: false, data: Buffer.alloc(0) }),
  });
  check("redis PONG is FAIL", redis.results.some((r) => r.title === "Redis unauthenticated" && r.sev === "FAIL"));

  const redisAuth = await runServiceExposure({
    ...base,
    tcpProbe: async (host, port) => (port === 6379 ? { ok: true, open: true, data: Buffer.from("-NOAUTH Authentication required.\r\n") } : { ok: false, open: false, data: Buffer.alloc(0) }),
    udpProbe: async () => ({ ok: false, data: Buffer.alloc(0) }),
  });
  check("redis NOAUTH passes", redisAuth.results.some((r) => r.title === "Redis unauthenticated" && r.sev === "PASS"));

  const multi = await runServiceExposure({
    ...base,
    tcpProbe: async (host, port) => {
      if (port === 11211) return { ok: true, open: true, data: Buffer.from("STAT pid 1\r\nEND\r\n") };
      if (port === 9200) return { ok: true, open: true, data: Buffer.from('HTTP/1.0 200 OK\r\n\r\n{"cluster_name":"x","tagline":"You Know, for Search"}') };
      if (port === 5900) return { ok: true, open: true, data: Buffer.from("RFB 003.008\n") };
      return { ok: false, open: false, data: Buffer.alloc(0) };
    },
    udpProbe: async () => ({ ok: false, data: Buffer.alloc(0) }),
  });
  check("memcached stats is FAIL", multi.results.some((r) => r.title === "Memcached unauthenticated" && r.sev === "FAIL"));
  check("elasticsearch is FAIL", multi.results.some((r) => r.title === "Elasticsearch unauthenticated" && r.sev === "FAIL"));
  check("VNC banner is WARN", multi.results.some((r) => r.title === "VNC exposed" && r.sev === "WARN"));

  const ntp = await runServiceExposure({
    ...base,
    tcpProbe: async () => ({ ok: false, open: false, data: Buffer.alloc(0) }),
    udpProbe: async () => ({ ok: true, data: Buffer.alloc(400) }),
  });
  check("NTP monlist amp is FAIL", ntp.results.some((r) => r.title === "NTP amplification" && r.sev === "FAIL"));

  console.log("");
  return { pass, fail };
};
