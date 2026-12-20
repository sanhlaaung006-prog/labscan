"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.snmpGetPacket = snmpGetPacket;
exports.udpScan = udpScan;
exports.snmpProbe = snmpProbe;
exports.runExternalSynScan = runExternalSynScan;
// Packet-level tools (pure Node + optional external binaries).
//
// Non-root techniques work everywhere: connected-UDP probes whose
// closed/open/filtered state is read from ICMP port-unreachable feedback
// and service replies, and a hand-built SNMPv1 packet. Privileged mode
// additionally shells out to nmap for a SYN scan (via `su -c` on rooted
// Android when not uid 0), with automatic fallback when unavailable.
const node_dgram_1 = __importDefault(require("node:dgram"));
const node_child_process_1 = require("node:child_process");
const device_1 = require("./device");
const brute_1 = require("./brute");
function berLength(len) {
    if (len < 128)
        return Buffer.from([len]);
    const bytes = [];
    let n = len;
    while (n > 0) {
        bytes.unshift(n & 0xff);
        n >>= 8;
    }
    return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function tlv(tag, content) {
    return Buffer.concat([Buffer.from([tag]), berLength(content.length), content]);
}
function berInt(values) {
    return tlv(0x02, Buffer.from(values));
}
/** Minimal SNMPv1 GetRequest for sysDescr (OID 1.3.6.1.2.1.1.1.0), community "public". */
function snmpGetPacket() {
    const oidContent = Buffer.from([43, 6, 1, 2, 1, 1, 1, 0]);
    const varBind = tlv(0x30, Buffer.concat([tlv(0x06, oidContent), Buffer.from([0x05, 0x00])]));
    const varList = tlv(0x30, varBind);
    const getReq = tlv(0xa0, Buffer.concat([berInt([0, 0, 0, 1]), berInt([0]), berInt([0]), varList]));
    return tlv(0x30, Buffer.concat([berInt([0]), tlv(0x04, Buffer.from("public", "utf8")), getReq]));
}
function dnsQueryPacket() {
    // id 0x1234, RD, one question: "." NS IN
    return Buffer.from([
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x02, 0x00, 0x01,
    ]);
}
function udpSpecs() {
    const ssdp = Buffer.from("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n", "utf8");
    const ntp = Buffer.alloc(48);
    ntp[0] = 0x1b;
    return [
        { port: 53, service: "DNS", payload: dnsQueryPacket() },
        { port: 67, service: "DHCP", payload: Buffer.alloc(0) },
        { port: 123, service: "NTP", payload: ntp },
        { port: 137, service: "NetBIOS-NS", payload: Buffer.from([0x00, 0x00, 0x01, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x43, 0x4b, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x00, 0x00, 0x21, 0x00, 0x01]) },
        { port: 161, service: "SNMP", payload: snmpGetPacket() },
        { port: 500, service: "IKE/IPsec", payload: Buffer.alloc(28) },
        { port: 514, service: "Syslog", payload: Buffer.from("<13>labscan udp probe\n", "utf8") },
        { port: 1194, service: "OpenVPN", payload: Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]) },
        { port: 1900, service: "SSDP/UPnP", payload: ssdp },
        { port: 4500, service: "IPsec NAT-T", payload: Buffer.alloc(8) },
        { port: 5353, service: "mDNS", payload: dnsQueryPacket() },
        { port: 11211, service: "Memcached(UDP)", payload: Buffer.from("stats\r\n", "utf8") },
    ];
}
function printableDetail(buf) {
    const hits = buf.toString("latin1").match(/[ -~]{5,}/g) ?? [];
    const cleaned = hits.map((s) => s.trim()).filter((s) => s.length >= 5).slice(0, 3);
    return cleaned.join(" · ").slice(0, 160);
}
function probeUdp(host, spec) {
    return new Promise((resolve) => {
        const sock = node_dgram_1.default.createSocket("udp4");
        let done = false;
        const finish = (state, detail) => {
            if (done)
                return;
            done = true;
            try {
                sock.close();
            }
            catch { /* ignore */ }
            resolve({ port: spec.port, service: spec.service, state, detail });
        };
        const timer = setTimeout(() => finish("filtered", "no response (open|filtered)"), 850);
        sock.on("error", () => { clearTimeout(timer); finish("closed", "ICMP port unreachable"); });
        sock.on("message", (msg) => {
            clearTimeout(timer);
            finish("open", printableDetail(msg) || `${msg.length} byte UDP reply`);
        });
        sock.bind(0, () => {
            try {
                sock.connect(spec.port, host, () => {
                    try {
                        sock.send(spec.payload);
                    }
                    catch {
                        clearTimeout(timer);
                        finish("filtered", "send failed");
                    }
                });
            }
            catch {
                clearTimeout(timer);
                finish("filtered", "connect failed");
            }
        });
    });
}
/**
 * Connected-UDP scan: an ICMP port-unreachable (surfaced as ECONNREFUSED on
 * a connected socket) means closed and is omitted; a reply means open;
 * silence means open|filtered. Works without root/raw sockets.
 */
async function udpScan(host) {
    const specs = udpSpecs();
    // Closed ports (ICMP unreachable) are filtered out; open/filtered remain.
    const results = await (0, brute_1.mapLimit)(specs, 4, (sp) => probeUdp(host, sp));
    return results.filter((r) => r.state !== "closed");
}
/** Hand-built SNMPv1 packet probe with community "public". */
async function snmpProbe(host) {
    return new Promise((resolve) => {
        const sock = node_dgram_1.default.createSocket("udp4");
        let done = false;
        const finish = (found, detail) => {
            if (done)
                return;
            done = true;
            try {
                sock.close();
            }
            catch { /* ignore */ }
            resolve({ found, detail });
        };
        const timer = setTimeout(() => finish(false, "no SNMP response to community public"), 2500);
        sock.on("error", () => { clearTimeout(timer); finish(false, "ICMP unreachable — UDP/161 closed or filtered"); });
        sock.on("message", (msg) => {
            clearTimeout(timer);
            const detail = printableDetail(msg);
            finish(true, detail ? `SNMP agent answered: ${detail}` : `SNMP response (${msg.length} bytes)`);
        });
        sock.bind(0, () => {
            try {
                sock.send(snmpGetPacket(), 161, host);
            }
            catch {
                clearTimeout(timer);
                finish(false, "send failed");
            }
        });
    });
}
const HOST_RE = /^[a-zA-Z0-9._:%-]+$/;
/**
 * External SYN scan via nmap when available (privileged/rooted mode).
 * On rooted Android (uid != 0) it escalates through `su -c` when su exists.
 * Returns null when nmap is unavailable or the scan could not run, so the
 * caller falls back to connect-scan results.
 */
async function runExternalSynScan(host) {
    const caps = (0, device_1.getCapabilities)();
    const nmap = caps.tools.nmap;
    if (!nmap || !HOST_RE.test(host))
        return null;
    const args = ["-sS", "-Pn", "--top-ports", "100", "-T4", host];
    const useSu = caps.isAndroid && caps.rooted && caps.uid !== 0 && !!caps.tools.su;
    const cmd = useSu ? caps.tools.su : nmap;
    const cmdArgs = useSu ? ["-c", `${nmap} ${args.join(" ")}`] : args;
    return new Promise((resolve) => {
        (0, node_child_process_1.execFile)(cmd, cmdArgs, { timeout: 120000 }, (err, stdout) => {
            const ports = [];
            for (const line of String(stdout ?? "").split(/\r?\n/)) {
                const m = line.match(/^(\d+)\/tcp\s+open\b/);
                if (m)
                    ports.push(parseInt(m[1], 10));
            }
            resolve(err && ports.length === 0 ? null : ports);
        });
    });
}
