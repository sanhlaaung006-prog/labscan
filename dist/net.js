"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.EXTRA_PORTS = exports.TOP_PORTS = void 0;
exports.isIp = isIp;
exports.setProxy = setProxy;
exports.getProxyUrl = getProxyUrl;
exports.maskedProxyUrl = maskedProxyUrl;
exports.connectViaProxy = connectViaProxy;
exports.setRequestGap = setRequestGap;
exports.requestGap = requestGap;
exports.setUserAgent = setUserAgent;
exports.userAgent = userAgent;
exports.proxyFetch = proxyFetch;
exports.setDohUrl = setDohUrl;
exports.dohResolve = dohResolve;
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
const node_http_1 = __importDefault(require("node:http"));
const node_https_1 = __importDefault(require("node:https"));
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
let currentProxy = null;
function setProxy(url) {
    if (!url) {
        currentProxy = null;
        return true;
    }
    try {
        const u = new URL(url);
        const proto = u.protocol.replace(":", "").toLowerCase();
        if (!["socks5", "socks5h", "http", "https"].includes(proto))
            return false;
        if (!u.hostname)
            return false;
        const port = u.port ? parseInt(u.port, 10) : proto.startsWith("socks") ? 1080 : 8080;
        currentProxy = {
            protocol: proto, host: u.hostname, port,
            user: decodeURIComponent(u.username ?? ""), pass: decodeURIComponent(u.password ?? ""),
        };
        return true;
    }
    catch {
        return false;
    }
}
function getProxyUrl() {
    return currentProxy ? `${currentProxy.protocol}://${currentProxy.host}:${currentProxy.port}` : null;
}
function maskedProxyUrl() {
    if (!currentProxy)
        return "none";
    const auth = currentProxy.user ? "***@" : "";
    return `${currentProxy.protocol}://${auth}${currentProxy.host}:${currentProxy.port}`;
}
// Per-socket leftover bytes carried between proxy-handshake stages.
// (Plain unshift()+re-listen LOSES bytes: removing the last 'data' listener
// auto-pauses the socket, so unshifted data is never re-emitted to the next
// reader. A WeakMap leftover avoids that entirely.)
const sockLeftovers = new WeakMap();
function takeLeftover(sock) {
    const b = sockLeftovers.get(sock);
    if (b)
        sockLeftovers.delete(sock);
    return b ?? Buffer.alloc(0);
}
function stashLeftover(sock, b) {
    if (b.length)
        sockLeftovers.set(sock, Buffer.from(b));
    else
        sockLeftovers.delete(sock);
}
/** Deliver any handshake leftover (the target's first bytes) to the next consumer. */
function handoffLeftover(sock) {
    const left = takeLeftover(sock);
    if (!left.length)
        return;
    try {
        sock.unshift(left);
    }
    catch { /* ignore */ }
    try {
        sock.resume();
    }
    catch { /* ignore */ }
}
function readExact(sock, n, timeoutMs = 8000) {
    return new Promise((resolve, reject) => {
        let buf = takeLeftover(sock);
        let done = false;
        const cleanup = () => {
            clearTimeout(timer);
            sock.off("data", onData);
            sock.off("error", onErr);
            sock.off("close", onErr);
        };
        const tryResolve = () => {
            if (done || buf.length < n)
                return;
            done = true;
            cleanup();
            const out = Buffer.from(buf.subarray(0, n));
            stashLeftover(sock, buf.subarray(n));
            resolve(out);
        };
        const onData = (d) => {
            buf = buf.length ? Buffer.concat([buf, d]) : d;
            tryResolve();
        };
        const onErr = (e) => {
            if (done)
                return;
            done = true;
            cleanup();
            reject(e ?? new Error("socket closed during proxy handshake"));
        };
        const timer = setTimeout(() => onErr(new Error("proxy handshake timeout")), timeoutMs);
        sock.on("data", onData);
        sock.on("error", onErr);
        sock.on("close", onErr);
        sock.resume();
        tryResolve();
    });
}
function readUntil(sock, marker, timeoutMs = 8000) {
    return new Promise((resolve, reject) => {
        let buf = takeLeftover(sock);
        let done = false;
        const cleanup = () => {
            clearTimeout(timer);
            sock.off("data", onData);
            sock.off("error", onErr);
            sock.off("close", onErr);
        };
        const tryResolve = () => {
            if (done)
                return;
            const idx = buf.indexOf(marker);
            if (idx < 0)
                return;
            done = true;
            cleanup();
            const out = Buffer.from(buf.subarray(0, idx + marker.length));
            stashLeftover(sock, buf.subarray(idx + marker.length));
            resolve(out);
        };
        const onData = (d) => {
            buf = buf.length ? Buffer.concat([buf, d]) : d;
            tryResolve();
        };
        const onErr = (e) => {
            if (done)
                return;
            done = true;
            cleanup();
            reject(e ?? new Error("socket closed during proxy handshake"));
        };
        const timer = setTimeout(() => onErr(new Error("proxy handshake timeout")), timeoutMs);
        sock.on("data", onData);
        sock.on("error", onErr);
        sock.on("close", onErr);
        sock.resume();
        tryResolve();
    });
}
function waitConnected(sock) {
    return new Promise((resolve, reject) => {
        sock.once("connect", () => resolve());
        sock.once("error", (e) => reject(e));
    });
}
/**
 * Open a TCP connection to host:port, via the configured SOCKS5 or HTTP
 * CONNECT proxy when one is set, otherwise direct. Resolves with a socket
 * ready to use (any pipelined target bytes already received are pushed
 * back with unshift so banner readers see them).
 */
async function connectViaProxy(host, port) {
    const px = currentProxy;
    if (!px)
        return node_net_1.default.connect({ host, port });
    const targetHost = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
    const sock = node_net_1.default.connect({ host: px.host, port: px.port });
    try {
        await waitConnected(sock);
        if (px.protocol.startsWith("socks")) {
            const methods = px.user ? [0, 2] : [0];
            sock.write(Buffer.from([5, methods.length, ...methods]));
            const greet = await readExact(sock, 2);
            if (greet[0] !== 5)
                throw new Error("not a SOCKS5 proxy");
            if (greet[1] === 2) {
                const u = Buffer.from(px.user, "utf8");
                const pw = Buffer.from(px.pass, "utf8");
                sock.write(Buffer.concat([Buffer.from([1, u.length]), u, Buffer.from([pw.length]), pw]));
                const auth = await readExact(sock, 2);
                if (auth[1] !== 0)
                    throw new Error("SOCKS5 authentication failed");
            }
            else if (greet[1] !== 0) {
                throw new Error("SOCKS5: no acceptable auth method");
            }
            let head;
            let addr;
            if (node_net_1.default.isIP(targetHost) === 4) {
                head = Buffer.from([5, 1, 0, 1]);
                addr = Buffer.from(targetHost.split(".").map((x) => parseInt(x, 10)));
            }
            else {
                const nameBuf = Buffer.from(targetHost, "utf8");
                if (nameBuf.length > 255)
                    throw new Error("hostname too long for SOCKS5");
                head = Buffer.from([5, 1, 0, 3, nameBuf.length]);
                addr = nameBuf;
            }
            const portBuf = Buffer.alloc(2);
            portBuf.writeUInt16BE(port, 0);
            sock.write(Buffer.concat([head, addr, portBuf]));
            const reply = await readExact(sock, 4);
            if (reply[1] !== 0)
                throw new Error(`SOCKS5 connect failed (code ${reply[1]})`);
            const atyp = reply[3];
            if (atyp === 1)
                await readExact(sock, 6);
            else if (atyp === 4)
                await readExact(sock, 18);
            else if (atyp === 3) {
                const l = await readExact(sock, 1);
                await readExact(sock, l[0] + 2);
            }
            else
                throw new Error("SOCKS5 bad reply address type");
            handoffLeftover(sock);
            return sock;
        }
        // HTTP CONNECT proxy
        const authLine = px.user
            ? "Proxy-Authorization: Basic " + Buffer.from(px.user + ":" + px.pass, "utf8").toString("base64") + "\r\n"
            : "";
        sock.write("CONNECT " + targetHost + ":" + port + " HTTP/1.1\r\nHost: " + targetHost + ":" + port + "\r\n" + authLine + "Proxy-Connection: Keep-Alive\r\n\r\n");
        const headBuf = await readUntil(sock, "\r\n\r\n");
        const statusLine = headBuf.toString("latin1").split("\r\n")[0] ?? "";
        if (!statusLine.includes(" 200 "))
            throw new Error("HTTP proxy CONNECT failed: " + (statusLine || "no response"));
        handoffLeftover(sock);
        return sock;
    }
    catch (e) {
        try {
            sock.destroy();
        }
        catch { /* ignore */ }
        throw e;
    }
}
/**
 * fetch() replacement that honours the configured proxy. Without a proxy it
 * is exactly global fetch. With one, the request is tunnelled (SOCKS5 or
 * HTTP CONNECT + TLS) so the HTTP traffic also exits via the proxy. Only
 * string bodies are needed by LabScope callers, so that is what is handled.
 */
// Politeness gap + User-Agent policy (settings-driven; applied to every request).
let minRequestGapMs = 0;
let lastRequestAt = 0;
let defaultUserAgent = "LabScope/16 (research scanner; authorised testing only)";
function setRequestGap(ms) {
    minRequestGapMs = Math.max(0, Math.min(5000, Math.round(ms) || 0));
}
function requestGap() { return minRequestGapMs; }
function setUserAgent(ua) {
    const v = String(ua || "").trim().slice(0, 200);
    defaultUserAgent = v || "LabScope/16 (research scanner; authorised testing only)";
}
function userAgent() { return defaultUserAgent; }
async function proxyFetch(input, init = {}) {
    if (minRequestGapMs > 0) {
        const wait = lastRequestAt + minRequestGapMs - Date.now();
        if (wait > 0)
            await new Promise((r) => setTimeout(r, wait));
        lastRequestAt = Date.now();
    }
    const headers = new Headers((init.headers ?? {}));
    if (!headers.has("user-agent"))
        headers.set("user-agent", defaultUserAgent);
    init = { ...init, headers };
    if (!currentProxy)
        return fetch(input, init);
    let url = input instanceof URL ? input : new URL(String(input));
    let method = (init.method ?? "GET").toUpperCase();
    let body = init.body == null ? undefined : String(init.body);
    for (let redirects = 0;; redirects++) {
        const res = await proxyFetchOnce(url, method, body, init);
        const loc = res.headers.get("location") ?? "";
        const isRedirect = [301, 302, 303, 307, 308].includes(res.status) && !!loc;
        if (!isRedirect || init.redirect === "manual")
            return res;
        if (init.redirect === "error")
            throw new Error("unexpected redirect");
        if (redirects > 10)
            throw new Error("too many redirects");
        try {
            res.body?.cancel?.();
        }
        catch { /* ignore */ }
        const next = new URL(loc, url);
        if (res.status === 303 || ((res.status === 301 || res.status === 302) && method === "POST")) {
            method = "GET";
            body = undefined;
        }
        url = next;
    }
}
async function proxyFetchOnce(url, method, body, init) {
    const isHttps = url.protocol === "https:";
    const port = url.port ? parseInt(url.port, 10) : isHttps ? 443 : 80;
    const raw = await connectViaProxy(url.hostname, port);
    let socket = raw;
    if (isHttps) {
        socket = await new Promise((resolve, reject) => {
            const ts = node_tls_1.default.connect({ socket: raw, servername: url.hostname, rejectUnauthorized: false });
            const to = setTimeout(() => reject(new Error("TLS handshake timeout")), 10000);
            ts.once("secureConnect", () => { clearTimeout(to); resolve(ts); });
            ts.once("error", (e) => { clearTimeout(to); reject(e); });
        });
    }
    const headers = {};
    const ih = init.headers;
    if (ih) {
        if (typeof ih.forEach === "function") {
            ih.forEach((v, k) => { headers[k] = v; });
        }
        else if (Array.isArray(ih)) {
            for (const pair of ih)
                headers[String(pair[0])] = String(pair[1]);
        }
        else {
            Object.assign(headers, ih);
        }
    }
    if (body != null && !Object.keys(headers).some((k) => k.toLowerCase() === "content-length")) {
        headers["content-length"] = String(Buffer.byteLength(body));
    }
    const req = (isHttps ? node_https_1.default : node_http_1.default).request({
        protocol: url.protocol,
        hostname: url.hostname,
        port,
        path: (url.pathname || "/") + url.search,
        method,
        headers,
        agent: false,
        createConnection: () => socket,
    });
    if (init.signal) {
        const sig = init.signal;
        if (sig.aborted) {
            try {
                req.destroy(new Error("aborted"));
            }
            catch { /* ignore */ }
        }
        else
            sig.addEventListener("abort", () => { try {
                req.destroy(new Error("aborted"));
            }
            catch { /* ignore */ } });
    }
    const incoming = await new Promise((resolve, reject) => {
        req.once("response", resolve);
        req.once("error", reject);
        if (body != null)
            req.write(body);
        req.end();
    });
    const hdrs = new Headers();
    const rawH = incoming.rawHeaders ?? [];
    for (let i = 0; i + 1 < rawH.length; i += 2) {
        const k = rawH[i].toLowerCase();
        const v = rawH[i + 1];
        if (k === "set-cookie")
            hdrs.append(k, v);
        else
            hdrs.set(k, v);
    }
    const bodyAny = incoming;
    bodyAny.cancel = async () => { try {
        incoming.destroy();
    }
    catch { /* ignore */ } };
    const status = incoming.statusCode ?? 0;
    const shim = {
        status,
        ok: status >= 200 && status < 300,
        url: url.toString(),
        headers: hdrs,
        body: incoming,
        redirected: false,
        text: async () => {
            const chunks = [];
            for await (const c of incoming)
                chunks.push(c);
            return Buffer.concat(chunks).toString("utf8");
        },
        json: async () => JSON.parse(await shim.text()),
        arrayBuffer: async () => {
            const chunks = [];
            for await (const c of incoming)
                chunks.push(c);
            const b = Buffer.concat(chunks);
            return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
        },
    };
    return shim;
}
// ---------------- DNS-over-HTTPS (used when a proxy is active) ----------------
const DOH_TYPE_CODES = { A: 1, NS: 2, CNAME: 5, PTR: 12, MX: 15, TXT: 16, AAAA: 28 };
let dohOverride = "";
/** Set the DoH endpoint from config/settings (env LABSCAN_DOH_URL still wins). */
function setDohUrl(u) {
    dohOverride = (u || "").trim();
}
function dohBase() {
    return (process.env.LABSCAN_DOH_URL || dohOverride || "https://dns.google/resolve").replace(/\/+$/, "");
}
/**
 * Resolve via DNS-over-HTTPS through the proxy tunnel (proxyFetch), so DNS
 * queries do not leak to the local resolver while anonymity mode is on.
 * Throws on transport/parse failure; callers fall back to the system resolver.
 */
async function dohResolve(host, type) {
    const base = dohBase();
    const sep = base.includes("?") ? (base.endsWith("?") || base.endsWith("&") ? "" : "&") : "?";
    const url = `${base}${sep}name=${encodeURIComponent(host)}&type=${type}`;
    const res = await proxyFetch(url, { headers: { accept: "application/dns-json" } });
    if (!res.ok)
        throw new Error(`DoH HTTP ${res.status}`);
    const j = (await res.json());
    if (typeof j.Status === "number" && j.Status !== 0 && !j.Answer)
        throw new Error(`DoH status ${j.Status}`);
    const code = DOH_TYPE_CODES[type];
    const rows = (j.Answer ?? []).filter((a) => a.type === code).map((a) => a.data);
    const clean = (v) => v.trim().replace(/\.$/, "");
    if (type === "MX") {
        return rows.map((d) => {
            const m = d.trim().match(/^(\d+)\s+(.+)$/);
            return m ? { exchange: clean(m[2]), priority: parseInt(m[1], 10) } : { exchange: clean(d), priority: 0 };
        });
    }
    if (type === "TXT") {
        return rows.map((d) => {
            const segs = [...d.matchAll(/"([^"]*)"/g)].map((m) => m[1]);
            return segs.length ? segs : [d.trim()];
        });
    }
    return rows.map(clean);
}
async function dohOr(p, fallback) {
    if (p) {
        try {
            return await p;
        }
        catch { /* fall through to system resolver */ }
    }
    return fallback();
}
async function resolveAll(host) {
    const via = !!getProxyUrl();
    const ptrName = node_net_1.default.isIP(host) === 4 ? `${host.split(".").reverse().join(".")}.in-addr.arpa` : null;
    const [a, aaaa, cname, mx, ns, txt, ptr] = await Promise.all([
        dohOr(via ? dohResolve(host, "A") : null, () => safe(node_dns_1.promises.resolve4(host), [])),
        dohOr(via ? dohResolve(host, "AAAA") : null, () => safe(node_dns_1.promises.resolve6(host), [])),
        dohOr(via ? dohResolve(host, "CNAME") : null, () => safe(node_dns_1.promises.resolveCname(host), [])),
        dohOr(via ? dohResolve(host, "MX") : null, () => safe(node_dns_1.promises.resolveMx(host), [])),
        dohOr(via ? dohResolve(host, "NS") : null, () => safe(node_dns_1.promises.resolveNs(host), [])),
        dohOr(via ? dohResolve(host, "TXT") : null, () => safe(node_dns_1.promises.resolveTxt(host), [])),
        dohOr(via && ptrName ? dohResolve(ptrName, "PTR") : null, () => safe(node_dns_1.promises.reverse(host), [])),
    ]);
    return { a, aaaa, cname, mx, ns, txt, ptr };
}
async function lookupAll(host) {
    if (getProxyUrl()) {
        try {
            const [a, aaaa] = await Promise.all([
                dohResolve(host, "A").catch(() => []),
                dohResolve(host, "AAAA").catch(() => []),
            ]);
            const out = [...new Set([...a, ...aaaa])];
            if (out.length)
                return out;
        }
        catch { /* fall through to system lookup */ }
    }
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
async function probePlain(ip, port, timeoutMs) {
    let s;
    try {
        s = await connectViaProxy(ip, port);
    }
    catch {
        return null;
    }
    void timeoutMs;
    return new Promise((resolve) => {
        let settled = false;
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
        const chunks = [];
        const grab = () => finish({ port, service: serviceName(port), banner: cleanBanner(chunks) });
        const grabTimer = setTimeout(grab, 1200);
        if (WEB_PORTS.has(port)) {
            try {
                s.write("GET / HTTP/1.0\r\nHost: x\r\n\r\n");
            }
            catch { /* ignore */ }
        }
        s.on("data", (d) => {
            chunks.push(d);
            const total = chunks.reduce((a, c) => a + c.length, 0);
            if (total > 512) {
                clearTimeout(grabTimer);
                grab();
            }
        });
        try {
            s.resume();
        }
        catch { /* ignore */ }
        s.once("error", () => { clearTimeout(grabTimer); finish(null); });
        s.once("close", () => { clearTimeout(grabTimer); grab(); });
    });
}
async function probeTls(ip, port, timeoutMs) {
    void timeoutMs;
    let rawSock;
    try {
        rawSock = await connectViaProxy(ip, port);
    }
    catch {
        return null;
    }
    return new Promise((resolve) => {
        let settled = false;
        const finish = (v) => {
            if (settled)
                return;
            settled = true;
            resolve(v);
        };
        const s = node_tls_1.default.connect({
            socket: rawSock,
            servername: node_net_1.default.isIP(ip) ? undefined : ip,
            rejectUnauthorized: false,
        }, () => {
            const cipher = s.getCipher();
            finish({ port, service: serviceName(port), banner: "TLS " + (s.getProtocol() ?? "") + " " + (cipher?.name ?? "") });
            try {
                s.destroy();
            }
            catch { /* ignore */ }
        });
        // after a successful TCP tunnel, a TLS error means something answered
        s.once("error", () => finish({ port, service: serviceName(port), banner: "accepts TCP but TLS handshake failed (filtered or non-TLS service)" }));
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
    try {
        let s;
        if (currentProxy) {
            const rawSock = await connectViaProxy(host, port);
            s = await new Promise((resolve, reject) => {
                const ts = node_tls_1.default.connect({ socket: rawSock, servername: node_net_1.default.isIP(host) ? undefined : host, rejectUnauthorized: false });
                const to = setTimeout(() => reject(new Error("TLS timeout")), 8000);
                ts.once("secureConnect", () => { clearTimeout(to); resolve(ts); });
                ts.once("error", (e) => { clearTimeout(to); reject(e); });
            });
        }
        else {
            s = await new Promise((resolve, reject) => {
                const ts = node_tls_1.default.connect({ host, port, rejectUnauthorized: false, servername: host, timeout: 8000 }, () => resolve(ts));
                ts.once("error", (e) => { try {
                    ts.destroy();
                }
                catch { /* ignore */ } reject(e); });
            });
        }
        const cert = s.getPeerCertificate(true);
        const issuerObj = cert.issuer;
        const issuer = issuerObj
            ? Object.entries(issuerObj).map(([k, v]) => `${k}=${v}`).join(", ")
            : "";
        const info = {
            protocol: s.getProtocol() ?? "?",
            cipher: s.getCipher()?.name ?? "?",
            authorized: s.authorized,
            authError: String(s.authorizationError ?? ""),
            subjectaltname: String(cert.subjectaltname ?? ""),
            issuer,
            validFrom: String(cert.valid_from ?? ""),
            validTo: String(cert.valid_to ?? ""),
            fingerprint256: String(cert.fingerprint256 ?? ""),
        };
        try {
            s.destroy();
        }
        catch { /* ignore */ }
        return info;
    }
    catch {
        return null;
    }
}
// ---------------- WHOIS ----------------
const TLD_SERVERS = {
    com: "whois.verisign-grs.com", net: "whois.verisign-grs.com", org: "whois.pir.org",
    io: "whois.nic.io", co: "whois.nic.co", me: "whois.nic.me", ai: "whois.nic.ai",
    app: "whois.nic.google", dev: "whois.nic.google", xyz: "whois.nic.xyz", so: "whois.nic.so",
};
async function whoisQuery(server, q) {
    const s = await connectViaProxy(server, 43);
    return new Promise((resolve, reject) => {
        const chunks = [];
        let total = 0;
        const timer = setTimeout(() => { try {
            s.destroy();
        }
        catch { /* ignore */ } reject(new Error("timeout")); }, 8000);
        s.on("data", (d) => { chunks.push(d); total += d.length; if (total > 65536) {
            try {
                s.destroy();
            }
            catch { /* ignore */ }
        } });
        try {
            s.resume();
        }
        catch { /* ignore */ }
        s.once("error", (e) => { clearTimeout(timer); reject(e); });
        s.once("close", () => { clearTimeout(timer); resolve(Buffer.concat(chunks).toString("utf8")); });
        try {
            s.write(q + "\r\n");
        }
        catch (e) {
            clearTimeout(timer);
            reject(e);
        }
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
