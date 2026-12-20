"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.EXTRA_PORTS = exports.TOP_PORTS = void 0;
exports.isIp = isIp;
exports.resolveAll = resolveAll;
exports.lookupAll = lookupAll;
exports.serviceName = serviceName;
exports.severityForPort = severityForPort;
exports.severityNote = severityNote;
exports.scanPorts = scanPorts;
exports.tlsInfo = tlsInfo;
exports.whoisLookup = whoisLookup;
const node_dns_1 = require("node:dns");
const node_net_1 = __importDefault(require("node:net"));
const node_tls_1 = __importDefault(require("node:tls"));
function isIp(h) {
    return node_net_1.default.isIP(h) !== 0;
}
async function safe(p, fallback) {
    try {
        return await p;
    }
    catch {
        return fallback;
    }
}
async function resolveAll(host) {
    const [a, aaaa, cname, mx, ns, txt, ptr] = await Promise.all([
        safe(node_dns_1.promises.resolve4(host), []),
        safe(node_dns_1.promises.resolve6(host), []),
        safe(node_dns_1.promises.resolveCname(host), []),
        safe(node_dns_1.promises.resolveMx(host), []),
        safe(node_dns_1.promises.resolveNs(host), []),
        safe(node_dns_1.promises.resolveTxt(host), []),
        safe(node_dns_1.promises.reverse(host), []),
    ]);
    return { a, aaaa, cname, mx, ns, txt, ptr };
}
async function lookupAll(host) {
    try {
        const rows = await node_dns_1.promises.lookup(host, { all: true });
        return rows.map((r) => r.address);
    }
    catch {
        return [];
    }
}
exports.TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 6379, 8080, 8443, 9000, 27017, 3128, 8000, 8888];
exports.EXTRA_PORTS = [81, 88, 111, 135, 139, 389, 465, 548, 554, 631, 873, 1080, 1099, 119, 1433, 1521, 1883, 2049, 2121, 2375, 2376, 3000, 3268, 4369, 4443, 4848, 5000, 5001, 5060, 5432, 5985, 5986, 6000, 6443, 7001, 7070, 7443, 8009, 8081, 8086, 8089, 8181, 8280, 8500, 8833, 8880, 9001, 9080, 9100, 9200, 9300, 10000, 10443, 11211, 15672, 27018, 28017, 61616, 8200, 8501, 9091, 12000, 16080, 18080, 50070, 49152];
const SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S", 1723: "PPTP",
    3306: "MySQL", 3389: "RDP", 5900: "VNC", 6379: "Redis", 8080: "HTTP-alt",
    8443: "HTTPS-alt", 9000: "HTTP-alt", 27017: "MongoDB", 3128: "HTTP-proxy",
    8000: "HTTP-alt", 8888: "HTTP-alt", 5432: "PostgreSQL", 9200: "Elasticsearch",
    2375: "Docker (unauth?)", 2376: "Docker TLS", 11211: "memcached",
    15672: "RabbitMQ mgmt", 61616: "ActiveMQ", 8086: "InfluxDB", 8500: "Consul",
    7001: "WebLogic", 9090: "Prometheus?", 3000: "Grafana/app", 5000: "app/registry",
};
function serviceName(p) {
    return SERVICES[p] ?? "";
}
const TLS_PORTS = new Set([443, 8443, 993, 995]);
const WEB_PORTS = new Set([80, 8080, 8000, 8888, 3128, 9000, 81, 8081, 8086, 8181, 8880, 9080, 18080]);
function severityForPort(p) {
    switch (p) {
        case 23: return "FAIL";
        case 21:
        case 3306:
        case 6379:
        case 27017:
        case 3389:
        case 5900:
        case 445:
        case 1723:
        case 2375:
        case 9200:
        case 11211:
            return "WARN";
        default: return "INFO";
    }
}
function severityNote(p) {
    switch (p) {
        case 23: return "cleartext remote login — disable";
        case 21: return "cleartext FTP — prefer SFTP/FTPS";
        case 3306: return "database exposed — bind localhost/VPN only";
        case 6379: return "Redis — require AUTH + non-public bind";
        case 27017: return "MongoDB — require auth + non-public bind";
        case 3389: return "RDP exposed — restrict source IPs";
        case 5900: return "VNC — tunnel or disable";
        case 445: return "SMB exposed — restrict source IPs";
        case 1723: return "PPTP is cryptographically broken — migrate";
        case 2375: return "Docker daemon unauthenticated — critical if real";
        case 9200: return "Elasticsearch exposed — lock down";
        case 11211: return "memcached exposed — UDP amp risk, restrict";
        default: return "";
    }
}
function cleanBanner(chunks) {
    const s = Buffer.concat(chunks).toString("utf8").replace(/\s+/g, " ").trim();
    return s.length > 100 ? s.slice(0, 100) : s;
}
function probePlain(ip, port, timeoutMs) {
    return new Promise((resolve) => {
        let settled = false;
        const s = node_net_1.default.createConnection({ host: ip, port });
        const finish = (v) => {
            if (settled)
                return;
            settled = true;
            try {
                s.destroy();
            }
            catch { /* ignore */ }
            resolve(v);
        };
        const connectTimer = setTimeout(() => finish(null), timeoutMs);
        s.once("error", () => { clearTimeout(connectTimer); finish(null); });
        s.once("connect", () => {
            clearTimeout(connectTimer);
            const chunks = [];
            let total = 0;
            const grab = () => finish({ port, service: serviceName(port), banner: cleanBanner(chunks) });
            const grabTimer = setTimeout(grab, 1200);
            if (WEB_PORTS.has(port))
                s.write("GET / HTTP/1.0\r\nHost: x\r\n\r\n");
            s.on("data", (d) => {
                chunks.push(d);
                total += d.length;
                if (total > 512) {
                    clearTimeout(grabTimer);
                    grab();
                }
            });
            s.once("close", () => { clearTimeout(grabTimer); grab(); });
        });
    });
}
function probeTls(ip, port, timeoutMs) {
    return new Promise((resolve) => {
        let settled = false;
        const finish = (v) => { if (!settled) {
            settled = true;
            resolve(v);
        } };
        const s = node_tls_1.default.connect({ host: ip, port, rejectUnauthorized: false, timeout: timeoutMs }, () => {
            const cipher = s.getCipher();
            finish({ port, service: serviceName(port), banner: `TLS ${s.getProtocol() ?? ""} ${cipher?.name ?? ""}`.trim() });
            try {
                s.destroy();
            }
            catch { /* ignore */ }
        });
        s.once("error", () => {
            // TCP connect test: distinguish closed from "accepts but TLS fails".
            const raw = node_net_1.default.createConnection({ host: ip, port });
            const killRaw = () => { try {
                raw.destroy();
            }
            catch { /* ignore */ } };
            const t = setTimeout(() => { killRaw(); finish(null); }, timeoutMs);
            raw.once("connect", () => {
                clearTimeout(t);
                killRaw();
                finish({ port, service: serviceName(port), banner: "accepts TCP but TLS handshake failed (filtered or non-TLS service)" });
            });
            raw.once("error", () => { clearTimeout(t); finish(null); });
        });
    });
}
async function scanPorts(ip, ports, timeoutMs = 900, concurrency = 48) {
    const out = [];
    let idx = 0;
    async function worker() {
        while (idx < ports.length) {
            const p = ports[idx++];
            const r = TLS_PORTS.has(p) ? await probeTls(ip, p, timeoutMs) : await probePlain(ip, p, timeoutMs);
            if (r)
                out.push(r);
        }
    }
    await Promise.all(Array.from({ length: Math.min(concurrency, ports.length) }, () => worker()));
    out.sort((a, b) => a.port - b.port);
    return out;
}
async function tlsInfo(host, port) {
    return new Promise((resolve) => {
        let settled = false;
        const done = (v) => { if (!settled) {
            settled = true;
            resolve(v);
        } };
        const s = node_tls_1.default.connect({ host, port, rejectUnauthorized: false, servername: host, timeout: 8000 }, () => {
            const cert = s.getPeerCertificate(true);
            const issuerObj = cert.issuer;
            const issuer = issuerObj
                ? Object.entries(issuerObj).map(([k, v]) => `${k}=${v}`).join(", ")
                : "";
            done({
                protocol: s.getProtocol() ?? "?",
                cipher: s.getCipher()?.name ?? "?",
                authorized: s.authorized,
                authError: String(s.authorizationError ?? ""),
                subjectaltname: String(cert.subjectaltname ?? ""),
                issuer,
                validFrom: String(cert.valid_from ?? ""),
                validTo: String(cert.valid_to ?? ""),
                fingerprint256: String(cert.fingerprint256 ?? ""),
            });
            try {
                s.destroy();
            }
            catch { /* ignore */ }
        });
        s.once("error", () => { try {
            s.destroy();
        }
        catch { /* ignore */ } done(null); });
    });
}
// ---------------- WHOIS ----------------
const TLD_SERVERS = {
    com: "whois.verisign-grs.com", net: "whois.verisign-grs.com", org: "whois.pir.org",
    io: "whois.nic.io", co: "whois.nic.co", me: "whois.nic.me", ai: "whois.nic.ai",
    app: "whois.nic.google", dev: "whois.nic.google", xyz: "whois.nic.xyz", so: "whois.nic.so",
};
function whoisQuery(server, q) {
    return new Promise((resolve, reject) => {
        const s = node_net_1.default.createConnection({ host: server, port: 43 });
        const chunks = [];
        let total = 0;
        const timer = setTimeout(() => { try {
            s.destroy();
        }
        catch { /* ignore */ } reject(new Error("timeout")); }, 8000);
        s.once("connect", () => s.write(q + "\r\n"));
        s.on("data", (d) => { chunks.push(d); total += d.length; if (total > 65536)
            s.destroy(); });
        s.once("error", (e) => { clearTimeout(timer); reject(e); });
        s.once("close", () => { clearTimeout(timer); resolve(Buffer.concat(chunks).toString("utf8")); });
    });
}
function findRefer(text) {
    for (const line of text.split(/\r?\n/)) {
        const l = line.trim();
        const low = l.toLowerCase();
        let v = null;
        if (low.startsWith("refer:"))
            v = l.slice(l.indexOf(":") + 1).trim();
        else if (low.startsWith("registrar whois server:"))
            v = l.slice(l.indexOf(":") + 1).trim();
        else if (low.startsWith("referralserver:"))
            v = l.slice(l.indexOf(":") + 1).trim().replace("whois://", "");
        if (v && !v.includes(" "))
            return v;
    }
    return null;
}
const WHOIS_KEYS = ["domain name:", "registrar:", "registrar whois server:", "whois server:",
    "updated date:", "creation date:", "created:", "updated:", "expiry date:", "expires on:",
    "expires:", "registrant organization:", "registrant name:", "orgname:", "org-name:",
    "netname:", "organization:", "cidr:", "status:"];
function extractWhois(text) {
    const out = [];
    let statuses = 0;
    for (const line of text.split(/\r?\n/)) {
        const l = line.trim();
        if (l.startsWith("%") || l.startsWith("#") || l.startsWith(">>>"))
            continue;
        const low = l.toLowerCase();
        for (const k of WHOIS_KEYS) {
            if (low.startsWith(k)) {
                if (k === "status:" && ++statuses > 2)
                    break;
                out.push(l.length > 130 ? l.slice(0, 130) + "..." : l);
                break;
            }
        }
        if (out.length >= 14)
            break;
    }
    return out;
}
async function whoisLookup(host) {
    try {
        let server;
        if (node_net_1.default.isIP(host) === 4)
            server = "whois.arin.net";
        else {
            const tld = host.includes(".") ? host.slice(host.lastIndexOf(".") + 1).toLowerCase() : "";
            server = TLD_SERVERS[tld] ?? "whois.iana.org";
        }
        let text = await whoisQuery(server, host);
        const refer = findRefer(text);
        if (refer && refer.toLowerCase() !== server.toLowerCase()) {
            const t2 = await whoisQuery(refer, host).catch(() => "");
            if (t2.length > 20)
                text = t2;
        }
        return extractWhois(text);
    }
    catch {
        return [];
    }
}
