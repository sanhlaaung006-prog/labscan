"use strict";
// ---------------------------------------------------------------------------
// Service exposure — read-only probes of commonly exposed datastores/admin
// services on their default ports: Redis, Memcached, MongoDB, Elasticsearch,
// MySQL, PostgreSQL, VNC, FTP, RDP, NTP (amplification). Each probe sends at
// most one small packet and classifies the reply. Seams injectable for tests.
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
exports.SERVICE_PROBE_COUNT = exports.SERVICEEXPOSURE_CHECKS = void 0;
exports.runServiceExposure = runServiceExposure;
const engine = __importStar(require("./engine"));
function hostOf(ctx) {
    return (ctx.host ?? ctx.target).replace(/^\[|\]$/g, "").split(":")[0] || ctx.target;
}
function defaultTcp(host, port, payload, timeoutMs) {
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const net = require("node:net");
    return new Promise((resolve) => {
        const sock = net.connect({ host, port });
        const chunks = [];
        let opened = false;
        const done = () => { try {
            sock.destroy();
        }
        catch { /* noop */ } resolve({ ok: chunks.length > 0, data: Buffer.concat(chunks), open: opened || chunks.length > 0 }); };
        const t = setTimeout(done, timeoutMs);
        sock.on("connect", () => { opened = true; if (payload)
            sock.write(payload);
        else
            setTimeout(() => { clearTimeout(t); done(); }, 250); });
        sock.on("data", (d) => { chunks.push(d); clearTimeout(t); setTimeout(done, 150); });
        sock.on("error", () => { clearTimeout(t); done(); });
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
function ascii(b) { return b.toString("latin1"); }
/** MongoDB legacy OP_QUERY {isMaster:1} against admin.$cmd. */
function mongoIsMaster() {
    const bson = Buffer.concat([
        Buffer.from([0x12, 0x00, 0x00, 0x00]), // doc length 18
        Buffer.from([0x10]), Buffer.from("isMaster\0"), // int32 field
        Buffer.from([0x01, 0x00, 0x00, 0x00]),
        Buffer.from([0x00]),
    ]);
    bson.writeUInt32LE(bson.length, 0);
    const body = Buffer.concat([
        Buffer.alloc(4), // flags
        Buffer.from("admin.$cmd\0"),
        Buffer.from([0x00, 0x00, 0x00, 0x00]), // nToSkip
        Buffer.from([0xff, 0xff, 0xff, 0xff]), // nToReturn -1
        bson,
    ]);
    const header = Buffer.alloc(16);
    header.writeUInt32LE(16 + body.length, 0);
    header.writeUInt32LE(2004, 12); // OP_QUERY
    return Buffer.concat([header, body]);
}
/** X.224 connection request (RDP negotiation). */
function rdpNeg() {
    return Buffer.from([
        0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00,
    ]);
}
/** NTP v2 monlist (udp 123) — 48-byte request with mode 6. */
function ntpMonlist() {
    const b = Buffer.alloc(48);
    b[0] = 0x17; // LI=0 VN=2 Mode=7 (control)
    b[1] = 0x02; // monlist
    b.writeUInt16BE(0x0023, 2); // count
    return b;
}
function sslRequest() {
    const b = Buffer.alloc(8);
    b.writeUInt32BE(8, 0);
    b.writeUInt32BE(80877103, 4);
    return b;
}
const PROBES = [
    {
        id: "svc.redis", name: "Redis unauthenticated", port: 6379, proto: "tcp", payload: Buffer.from("PING\r\n"),
        classify(data) {
            const s = ascii(data);
            if (/\+PONG/.test(s))
                return { sev: "FAIL", detail: "Redis answered PING with no authentication — full datastore read/write" };
            if (/NOAUTH|AUTH/.test(s))
                return { sev: "PASS", detail: "Redis reachable but requires authentication" };
            return null;
        },
    },
    {
        id: "svc.memcached", name: "Memcached unauthenticated", port: 11211, proto: "tcp", payload: Buffer.from("stats\r\n"),
        classify(data) {
            const s = ascii(data);
            if (/STAT /i.test(s))
                return { sev: "FAIL", detail: "Memcached served stats with no authentication — cache contents readable, often used for session theft" };
            if (/ERROR/.test(s))
                return { sev: "PASS", detail: "Memcached reachable but refused the stats command" };
            return null;
        },
    },
    {
        id: "svc.mongodb", name: "MongoDB unauthenticated", port: 27017, proto: "tcp", payload: mongoIsMaster(),
        classify(data) {
            const s = ascii(data);
            if (/ismaster|isMaster|maxBsonObjectSize|readOnly/i.test(s))
                return { sev: "FAIL", detail: "MongoDB answered isMaster without credentials — databases likely browsable" };
            return null;
        },
    },
    {
        id: "svc.elasticsearch", name: "Elasticsearch unauthenticated", port: 9200, proto: "tcp",
        payload: Buffer.from("GET / HTTP/1.0\r\nHost: localhost\r\n\r\n"),
        classify(data) {
            const s = ascii(data);
            if (/cluster_name|You Know, for Search/i.test(s))
                return { sev: "FAIL", detail: "Elasticsearch exposed without auth — indices (often containing PII/logs) readable" };
            return null;
        },
    },
    {
        id: "svc.mysql", name: "MySQL exposed", port: 3306, proto: "tcp", payload: null,
        classify(data) {
            const s = ascii(data);
            const m = /mysql_native_password|caching_sha2_password/.test(s);
            if (m) {
                const ver = /([\d.]+)-MariaDB|([\d.]+)/.exec(s.slice(0, 60));
                return { sev: "WARN", detail: `MySQL greeting received${ver ? ` (version ${ver[1] || ver[2]})` : ""} — database port exposed to the network` };
            }
            return null;
        },
    },
    {
        id: "svc.postgresql", name: "PostgreSQL exposed", port: 5432, proto: "tcp", payload: sslRequest(),
        classify(data) {
            const s = ascii(data);
            if (/^[SN]/.test(s))
                return { sev: "WARN", detail: "PostgreSQL answered the SSLRequest probe — database port exposed to the network" };
            return null;
        },
    },
    {
        id: "svc.vnc", name: "VNC exposed", port: 5900, proto: "tcp", payload: null,
        classify(data) {
            const s = ascii(data);
            if (/^RFB /.test(s))
                return { sev: "WARN", detail: `VNC desktop service exposed (${s.split("\n")[0].trim()}) — brute-forceable remote desktop` };
            return null;
        },
    },
    {
        id: "svc.ftp", name: "FTP banner", port: 21, proto: "tcp", payload: null,
        classify(data) {
            const s = ascii(data);
            if (/^220[ -]/m.test(s))
                return { sev: "WARN", detail: `FTP service exposed (${s.split("\n")[0].trim().slice(0, 60)}) — legacy cleartext file transfer` };
            return null;
        },
    },
    {
        id: "svc.rdp", name: "RDP exposed", port: 3389, proto: "tcp", payload: rdpNeg(),
        classify(data) {
            if (data.length >= 11 && data[0] === 0x03 && data[1] === 0x00)
                return { sev: "WARN", detail: "RDP negotiation accepted — remote desktop exposed (BlueKeep-class risk + brute force)" };
            return null;
        },
    },
    {
        id: "svc.ntp", name: "NTP amplification", port: 123, proto: "udp", payload: ntpMonlist(),
        classify(data, _open) {
            if (data.length > 100)
                return { sev: "FAIL", detail: "NTP answered monlist with a large reply — amplifiable (used in DDoS reflection)" };
            if (data.length >= 48)
                return { sev: "INFO", detail: "NTP service responds (monlist not enabled)" };
            return null;
        },
    },
];
function probeSpec(p) {
    return {
        id: p.id,
        category: "Service exposure",
        title: p.name,
        async run(ctx) {
            const host = hostOf(ctx);
            const tcp = ctx.tcpProbe ?? defaultTcp;
            const udp = ctx.udpProbe ?? defaultUdp;
            try {
                const r = p.proto === "tcp"
                    ? await tcp(host, p.port, p.payload, 2500)
                    : await udp(host, p.port, p.payload ?? Buffer.alloc(0), 2500);
                const open = p.proto === "tcp" ? r.open ?? r.ok : r.ok;
                if (!open && !r.ok)
                    return [{ sev: "PASS", title: p.name, detail: `no response on port ${p.port} — service not exposed` }];
                const verdict = p.classify(r.data, !!open);
                if (verdict)
                    return [{ sev: verdict.sev, title: p.name, detail: verdict.detail }];
                return [{ sev: "PASS", title: p.name, detail: `port ${p.port} answered but not as a vulnerable/unauthenticated ${p.name.split(" ")[0]} service` }];
            }
            catch {
                return [{ sev: "PASS", title: p.name, detail: `port ${p.port} unreachable` }];
            }
        },
    };
}
exports.SERVICEEXPOSURE_CHECKS = PROBES.map(probeSpec);
exports.SERVICE_PROBE_COUNT = PROBES.length;
async function runServiceExposure(ctx, opts = {}) {
    const outcome = await engine.runChecks(exports.SERVICEEXPOSURE_CHECKS, ctx, {
        authorised: ctx.authorised, concurrency: 4, engineName: "serviceexposure",
    });
    if (opts.onResult)
        for (const r of outcome.results)
            opts.onResult(r);
    return outcome;
}
