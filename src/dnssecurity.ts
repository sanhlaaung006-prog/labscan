// ---------------------------------------------------------------------------
// DNS security — AXFR zone transfer test against each nameserver and
// open-resolver detection (recursive query honoured for strangers).
// Raw DNS packets over TCP/UDP; seams injectable for tests.
// ---------------------------------------------------------------------------

import * as engine from "./engine";

export interface DnsSecDns {
  resolveNs(name: string): Promise<string[]>;
}

export interface TcpProbe {
  (host: string, port: number, payload: Buffer, timeoutMs: number): Promise<{ ok: boolean; data: Buffer }>;
}

export interface UdpProbe {
  (host: string, port: number, payload: Buffer, timeoutMs: number): Promise<{ ok: boolean; data: Buffer }>;
}

export interface DnsSecCtx {
  target: string;
  domain?: string;
  authorised: boolean;
  effort: number;
  dnsLike?: DnsSecDns;
  tcpProbe?: TcpProbe;
  udpProbe?: UdpProbe;
}

function domainOf(ctx: DnsSecCtx): string {
  return (ctx.domain ?? ctx.target).replace(/\.$/, "").replace(/^www\./, "");
}

function defaultDns(): DnsSecDns {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const dns = require("node:dns").promises;
  return { resolveNs: (n) => dns.resolveNs(n) };
}

function defaultTcp(host: string, port: number, payload: Buffer, timeoutMs: number): Promise<{ ok: boolean; data: Buffer }> {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const net = require("node:net") as typeof import("node:net");
  return new Promise((resolve) => {
    const sock = net.connect({ host, port });
    const chunks: Buffer[] = [];
    const done = (ok: boolean) => { try { sock.destroy(); } catch { /* noop */ } resolve({ ok, data: Buffer.concat(chunks) }); };
    const t = setTimeout(() => done(chunks.length > 0), timeoutMs);
    sock.on("connect", () => sock.write(payload));
    sock.on("data", (d: Buffer) => {
      chunks.push(d);
      clearTimeout(t);
      setTimeout(() => done(true), 300);
    });
    sock.on("error", () => { clearTimeout(t); done(false); });
  });
}

function defaultUdp(host: string, port: number, payload: Buffer, timeoutMs: number): Promise<{ ok: boolean; data: Buffer }> {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const dgram = require("node:dgram") as typeof import("node:dgram");
  return new Promise((resolve) => {
    const sock = dgram.createSocket("udp4");
    const done = (ok: boolean, data = Buffer.alloc(0)) => { try { sock.close(); } catch { /* noop */ } resolve({ ok, data }); };
    const t = setTimeout(() => done(false), timeoutMs);
    sock.on("error", () => { clearTimeout(t); done(false); });
    sock.on("message", (msg) => { clearTimeout(t); done(true, msg); });
    sock.send(payload, port, host, (err) => { if (err) { clearTimeout(t); done(false); } });
  });
}

/** Encode a DNS name ("a.b" → length-prefixed labels). */
export function encodeName(name: string): Buffer {
  const parts = name.replace(/\.$/, "").split(".").filter(Boolean);
  const bufs = parts.map((p) => Buffer.concat([Buffer.from([p.length]), Buffer.from(p)]));
  return Buffer.concat([...bufs, Buffer.from([0])]);
}

/** Build a standard DNS query (one question). */
export function buildQuery(id: number, name: string, qtype: number, rd: boolean): Buffer {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(rd ? 0x0100 : 0x0000, 2);
  header.writeUInt16BE(1, 4);
  const q = Buffer.concat([encodeName(name), Buffer.alloc(4)]);
  q.writeUInt16BE(qtype, q.length - 4);
  q.writeUInt16BE(1, q.length - 2); // IN
  return Buffer.concat([header, q]);
}

const AXFR = 252, A = 1;

const zoneTransfer: engine.CheckSpec<DnsSecCtx> = {
  id: "dns.axfr",
  category: "DNS security",
  title: "Zone transfer (AXFR)",
  async run(ctx) {
    const d = domainOf(ctx);
    const dns = ctx.dnsLike ?? defaultDns();
    const tcp = ctx.tcpProbe ?? defaultTcp;
    let nameservers: string[] = [];
    try { nameservers = (await dns.resolveNs(d)).slice(0, 3); } catch { /* no NS */ }
    if (!nameservers.length) return [{ sev: "INFO", title: "Zone transfer (AXFR)", detail: `no nameservers resolved for ${d} — AXFR skipped` }];
    const open: string[] = [];
    for (const ns of nameservers) {
      const q = buildQuery(0x1a2b, d, AXFR, false);
      const msg = Buffer.concat([Buffer.from([0, q.length]), q]); // TCP length prefix
      const r = await tcp(ns.replace(/\.$/, ""), 53, msg, 4000);
      if (!r.ok || r.data.length < 14) continue;
      const answers = r.data.readUInt16BE(6);
      const rcode = r.data.readUInt16BE(3) & 0x000f;
      if (rcode === 0 && answers >= 2) open.push(`${ns} (${answers} records)`);
    }
    if (open.length) return [{ sev: "FAIL", title: "Zone transfer (AXFR)", detail: `nameserver(s) ${open.join("; ")} handed over the full zone — every internal host/domain is exposed` }];
    return [{ sev: "PASS", title: "Zone transfer (AXFR)", detail: `AXFR refused by all ${nameservers.length} nameserver(s) tested` }];
  },
};

const openResolver: engine.CheckSpec<DnsSecCtx> = {
  id: "dns.open-resolver",
  category: "DNS security",
  title: "Open resolver",
  async run(ctx) {
    const d = domainOf(ctx);
    const udp = ctx.udpProbe ?? defaultUdp;
    // Ask the target's resolver to resolve a name outside its own domain.
    const r = await udp(d, 53, buildQuery(0x3344, "one.one.one.one", A, true), 3500);
    if (!r.ok || r.data.length < 12) return [{ sev: "PASS", title: "Open resolver", detail: "no recursive answer from the target resolver (not an open resolver)" }];
    const flags = r.data.readUInt16BE(2);
    const ra = (flags & 0x0080) !== 0;
    const answers = r.data.readUInt16BE(6);
    if (ra && answers > 0) return [{ sev: "WARN", title: "Open resolver", detail: "resolver answers recursion for strangers — usable for DNS amplification attacks and cache poisoning" }];
    return [{ sev: "PASS", title: "Open resolver", detail: ra ? "recursion available but no answer returned" : "recursion not available to strangers" }];
  },
};

export const DNSSECURITY_CHECKS: engine.CheckSpec<DnsSecCtx>[] = [zoneTransfer, openResolver];

export async function runDnsSecurity(
  ctx: DnsSecCtx,
  opts: { onResult?: (r: engine.CheckResult & { checkId: string; category: string }) => void } = {},
): Promise<engine.RunOutcome> {
  const outcome = await engine.runChecks(DNSSECURITY_CHECKS, ctx, {
    authorised: ctx.authorised, concurrency: 2, engineName: "dnssecurity",
  });
  if (opts.onResult) for (const r of outcome.results) opts.onResult(r);
  return outcome;
}
