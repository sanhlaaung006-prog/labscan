"use strict";
// ---------------------------------------------------------------------------
// DNS security — AXFR zone transfer test against each nameserver and
// open-resolver detection (recursive query honoured for strangers).
// Raw DNS packets over TCP/UDP; seams injectable for tests.
// ---------------------------------------------------------------------------
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.DNSSECURITY_CHECKS = void 0;
exports.encodeName = encodeName;
exports.buildQuery = buildQuery;
exports.runDnsSecurity = runDnsSecurity;
const engine = __importStar(require("./engine"));
function domainOf(ctx) {
    return (ctx.domain ?? ctx.target).replace(/\.$/, "").replace(/^www\./, "");
}
function defaultDns() {
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const dns = require("node:dns").promises;
    return { resolveNs: (n) => dns.resolveNs(n) };
}
function defaultTcp(host, port, payload, timeoutMs) {
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const net = require("node:net");
    return new Promise((resolve) => {
        const sock = net.connect({ host, port });
        const chunks = [];
        const done = (ok) => { try {
            sock.destroy();
        }
        catch { /* noop */ } resolve({ ok, data: Buffer.concat(chunks) }); };
        const t = setTimeout(() => done(chunks.length > 0), timeoutMs);
        sock.on("connect", () => sock.write(payload));
        sock.on("data", (d) => {
            chunks.push(d);
            clearTimeout(t);
            setTimeout(() => done(true), 300);
        });
        sock.on("error", () => { clearTimeout(t); done(false); });
    });
}
function defaultUdp(host, port, payload, timeoutMs) {
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const dgram = require("node:dgram");
    return new Promise((resolve) => {
        const sock = dgram.createSocket("udp4");
        const done = (ok, data = Buffer.alloc(0)) => { try {
            sock.close();
        }
        catch { /* noop */ } resolve({ ok, data }); };
        const t = setTimeout(() => done(false), timeoutMs);
        sock.on("error", () => { clearTimeout(t); done(false); });
        sock.on("message", (msg) => { clearTimeout(t); done(true, msg); });
        sock.send(payload, port, host, (err) => { if (err) {
            clearTimeout(t);
            done(false);
        } });
    });
}
/** Encode a DNS name ("a.b" → length-prefixed labels). */
function encodeName(name) {
    const parts = name.replace(/\.$/, "").split(".").filter(Boolean);
    const bufs = parts.map((p) => Buffer.concat([Buffer.from([p.length]), Buffer.from(p)]));
    return Buffer.concat([...bufs, Buffer.from([0])]);
}
/** Build a standard DNS query (one question). */
function buildQuery(id, name, qtype, rd) {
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
const zoneTransfer = {
    id: "dns.axfr",
    category: "DNS security",
    title: "Zone transfer (AXFR)",
    async run(ctx) {
        const d = domainOf(ctx);
        const dns = ctx.dnsLike ?? defaultDns();
        const tcp = ctx.tcpProbe ?? defaultTcp;
        let nameservers = [];
        try {
            nameservers = (await dns.resolveNs(d)).slice(0, 3);
        }
        catch { /* no NS */ }
        if (!nameservers.length)
            return [{ sev: "INFO", title: "Zone transfer (AXFR)", detail: `no nameservers resolved for ${d} — AXFR skipped` }];
        const open = [];
        for (const ns of nameservers) {
            const q = buildQuery(0x1a2b, d, AXFR, false);
            const msg = Buffer.concat([Buffer.from([0, q.length]), q]); // TCP length prefix
            const r = await tcp(ns.replace(/\.$/, ""), 53, msg, 4000);
            if (!r.ok || r.data.length < 14)
                continue;
            const answers = r.data.readUInt16BE(6);
            const rcode = r.data.readUInt16BE(3) & 0x000f;
            if (rcode === 0 && answers >= 2)
                open.push(`${ns} (${answers} records)`);
        }
        if (open.length)
            return [{ sev: "FAIL", title: "Zone transfer (AXFR)", detail: `nameserver(s) ${open.join("; ")} handed over the full zone — every internal host/domain is exposed` }];
        return [{ sev: "PASS", title: "Zone transfer (AXFR)", detail: `AXFR refused by all ${nameservers.length} nameserver(s) tested` }];
    },
};
const openResolver = {
    id: "dns.open-resolver",
    category: "DNS security",
    title: "Open resolver",
    async run(ctx) {
        const d = domainOf(ctx);
        const udp = ctx.udpProbe ?? defaultUdp;
        // Ask the target's resolver to resolve a name outside its own domain.
        const r = await udp(d, 53, buildQuery(0x3344, "one.one.one.one", A, true), 3500);
        if (!r.ok || r.data.length < 12)
            return [{ sev: "PASS", title: "Open resolver", detail: "no recursive answer from the target resolver (not an open resolver)" }];
        const flags = r.data.readUInt16BE(2);
        const ra = (flags & 0x0080) !== 0;
        const answers = r.data.readUInt16BE(6);
        if (ra && answers > 0)
            return [{ sev: "WARN", title: "Open resolver", detail: "resolver answers recursion for strangers — usable for DNS amplification attacks and cache poisoning" }];
        return [{ sev: "PASS", title: "Open resolver", detail: ra ? "recursion available but no answer returned" : "recursion not available to strangers" }];
    },
};
exports.DNSSECURITY_CHECKS = [zoneTransfer, openResolver];
async function runDnsSecurity(ctx, opts = {}) {
    const outcome = await engine.runChecks(exports.DNSSECURITY_CHECKS, ctx, {
        authorised: ctx.authorised, concurrency: 2, engineName: "dnssecurity",
    });
    if (opts.onResult)
        for (const r of outcome.results)
            opts.onResult(r);
    return outcome;
}
