"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.SENSITIVE_PATH_HINTS = void 0;
exports.mapLimit = mapLimit;
exports.bruteSubdomains = bruteSubdomains;
exports.brutePaths = brutePaths;
exports.bruteLogin = bruteLogin;
exports.discoverLoginForm = discoverLoginForm;
exports.verifyPaths = verifyPaths;
exports.followUpSubdomains = followUpSubdomains;
exports.checkFtpAnonymous = checkFtpAnonymous;
exports.checkRedisNoAuth = checkRedisNoAuth;
exports.checkElasticNoAuth = checkElasticNoAuth;
exports.checkSmtpOpenRelay = checkSmtpOpenRelay;
exports.checkMemcached = checkMemcached;
exports.checkDockerApi = checkDockerApi;
exports.checkFtpLogin = checkFtpLogin;
exports.checkRedisAuth = checkRedisAuth;
exports.checkSmtpLogin = checkSmtpLogin;
exports.checkZoneTransfer = checkZoneTransfer;
const node_dns_1 = require("node:dns");
const node_net_1 = __importDefault(require("node:net"));
const net_1 = require("./net");
const node_dgram_1 = __importDefault(require("node:dgram"));
async function mapLimit(items, limit, fn) {
    const out = new Array(items.length);
    let idx = 0;
    async function worker() {
        while (idx < items.length) {
            const i = idx++;
            out[i] = await fn(items[i]);
        }
    }
    await Promise.all(Array.from({ length: Math.min(limit, items.length) }, () => worker()));
    return out;
}
// ---------------- subdomains ----------------
/** Proxy-aware resolvers: with anonymity on, DNS goes via DoH through the
 *  tunnel instead of leaking to the local resolver. Transport failures fall
 *  back to the system resolver; genuine NXDOMAIN (empty DoH answer) throws
 *  like dns.* does, so callers' try/catch flow is unchanged. */
async function resolve4Aware(host) {
    if ((0, net_1.getProxyUrl)()) {
        try {
            const r = (await (0, net_1.dohResolve)(host, "A"));
            if (r.length)
                return r;
            throw new Error("ENOTFOUND");
        }
        catch (e) {
            if (e?.message === "ENOTFOUND")
                throw e;
        }
    }
    return node_dns_1.promises.resolve4(host);
}
async function resolve6Aware(host) {
    if ((0, net_1.getProxyUrl)()) {
        try {
            const r = (await (0, net_1.dohResolve)(host, "AAAA"));
            if (r.length)
                return r;
            throw new Error("ENOTFOUND");
        }
        catch (e) {
            if (e?.message === "ENOTFOUND")
                throw e;
        }
    }
    return node_dns_1.promises.resolve6(host);
}
async function resolveNsAware(host) {
    if ((0, net_1.getProxyUrl)()) {
        try {
            const r = (await (0, net_1.dohResolve)(host, "NS"));
            if (r.length)
                return r;
            throw new Error("ENOTFOUND");
        }
        catch (e) {
            if (e?.message === "ENOTFOUND")
                throw e;
        }
    }
    return node_dns_1.promises.resolveNs(host);
}
async function bruteSubdomains(domain, words, concurrency = 40) {
    let wildcard = false;
    try {
        const probe = `zz${Math.random().toString(36).slice(2, 10)}.${domain}`;
        await resolve4Aware(probe);
        wildcard = true;
    }
    catch { /* no wildcard */ }
    const found = [];
    await mapLimit(words, concurrency, async (w) => {
        const host = `${w}.${domain}`;
        try {
            const ips = await resolve4Aware(host);
            if (ips.length)
                found.push({ host, ips });
            return;
        }
        catch { /* try v6 */ }
        try {
            const ips6 = await resolve6Aware(host);
            if (ips6.length)
                found.push({ host, ips: ips6 });
        }
        catch { /* not found */ }
    });
    found.sort((a, b) => a.host.localeCompare(b.host));
    return { found, wildcard, tried: words.length };
}
const UA = "LabScope/1.0 (+authorised lab scanner)";
async function fetchStatus(url) {
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), 8000);
    try {
        const res = await (0, net_1.proxyFetch)(url, {
            redirect: "manual",
            headers: { "user-agent": UA },
            signal: ctl.signal,
        });
        const cl = parseInt(res.headers.get("content-length") ?? "", 10);
        const status = res.status;
        try {
            await res.body?.cancel();
        }
        catch { /* ignore */ }
        return { status, len: Number.isNaN(cl) ? -1 : cl };
    }
    finally {
        clearTimeout(t);
    }
}
async function brutePaths(base, paths, concurrency = 15) {
    let baselineSig = null;
    try {
        const rnd = "/zz" + Math.random().toString(36).slice(2, 12);
        const b = await fetchStatus(base + rnd);
        baselineSig = `${b.status}:${b.len}`;
    }
    catch { /* ignore */ }
    const hits = [];
    let suppressed = 0;
    await mapLimit(paths, concurrency, async (p) => {
        try {
            const r = await fetchStatus(base + p);
            const sig = `${r.status}:${r.len}`;
            if (baselineSig && sig === baselineSig) {
                suppressed++;
                return;
            }
            if ([200, 301, 302, 401, 403, 500].includes(r.status)) {
                hits.push({ path: p, status: r.status, len: r.len, sig });
            }
        }
        catch { /* ignore */ }
    });
    hits.sort((a, b) => a.path.localeCompare(b.path));
    return { hits, baselineSig, tried: paths.length, suppressed };
}
exports.SENSITIVE_PATH_HINTS = [
    ".git/", ".env", "wp-config", ".bak", "backup", "credentials", "id_rsa", "id_dsa",
    ".aws/", "config.php", "settings.json", "secrets", "private.key", "server.key", "heapdump",
    "phpinfo", "actuator/env", ".npmrc", ".gitignore", ".ssh", "authorized_keys", "id_ed25519",
    "terraform", "kubeconfig", "package.json", "composer", "actuator", "swagger", "openapi",
    "wp-json", "xmlrpc", "php.ini", "database.yml", "application.yml", "application.properties",
    ".sql", ".zip", ".tar.gz", ".pfx", ".p12", "private.pem", "BEGIN",
];
async function bruteLogin(loginUrl, pairs, opts) {
    let tried = 0;
    for (const { user, pass } of pairs) {
        if (tried >= opts.maxAttempts)
            break;
        tried++;
        try {
            const body = new URLSearchParams({ [opts.userField]: user, [opts.passField]: pass }).toString();
            const ctl = new AbortController();
            const t = setTimeout(() => ctl.abort(), 8000);
            let res;
            try {
                res = await (0, net_1.proxyFetch)(loginUrl, {
                    method: "POST",
                    redirect: "manual",
                    headers: { "content-type": "application/x-www-form-urlencoded", "user-agent": UA },
                    body,
                    signal: ctl.signal,
                });
            }
            finally {
                clearTimeout(t);
            }
            const loc = res.headers.get("location") ?? "";
            const text = await res.text().catch(() => "");
            const failWords = /invalid|incorrect|failed|wrong|denied|try again|no such user/i.test(text);
            const okWords = /welcome|dashboard|logout|sign out|my account/i.test(text);
            const success = (res.status >= 300 && res.status < 400 && !/login|signin|sign-in|auth/i.test(loc)) ||
                (res.status === 200 && okWords && !failWords);
            if (success)
                return { found: { user, pass }, tried };
        }
        catch { /* keep trying */ }
        if (opts.delayMs > 0)
            await new Promise((res2) => setTimeout(res2, opts.delayMs));
    }
    return { found: null, tried };
}
// ---------------- multi-step follow-ups ----------------
async function fetchTextCapped(url, ms = 6000, cap = 65536) {
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), ms);
    try {
        const res = await (0, net_1.proxyFetch)(url, { headers: { "user-agent": UA }, signal: ctl.signal });
        const server = res.headers.get("server") ?? "";
        const contentType = res.headers.get("content-type") ?? "";
        const finalUrl = res.url || url;
        const status = res.status;
        let text = "";
        try {
            const reader = res.body?.getReader();
            if (reader) {
                const dec = new TextDecoder();
                while (text.length < cap) {
                    const { done, value } = await reader.read();
                    if (done)
                        break;
                    text += dec.decode(value, { stream: true });
                    if (text.length >= cap) {
                        try {
                            await reader.cancel();
                        }
                        catch { /* ignore */ }
                        break;
                    }
                }
            }
            else {
                text = (await res.text().catch(() => "")).slice(0, cap);
            }
        }
        catch { /* partial text is fine */ }
        return { status, finalUrl, server, contentType, text: text.slice(0, cap) };
    }
    catch {
        return null;
    }
    finally {
        clearTimeout(t);
    }
}
function inputAttrs(tag) {
    const out = {};
    for (const m of tag.matchAll(/([a-zA-Z-]+)\s*=\s*"([^"]*)"|([a-zA-Z-]+)\s*=\s*'([^']*)'/g)) {
        const key = (m[1] ?? m[3] ?? "").toLowerCase();
        const val = m[2] ?? m[4] ?? "";
        if (key)
            out[key] = val;
    }
    return out;
}
async function discoverLoginForm(baseUrl, preferredUrl, extraPaths = []) {
    const candidates = [];
    const add = (u) => { if (u && !candidates.includes(u))
        candidates.push(u); };
    if (preferredUrl)
        add(preferredUrl);
    for (const lp of extraPaths)
        add(baseUrl.replace(/\/+$/, "") + lp);
    for (const u of candidates) {
        const page = await fetchTextCapped(u, 6000, 200000);
        if (!page || page.status >= 500)
            continue;
        const html = page.text;
        for (const formMatch of html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
            const formAttrs = inputAttrs(formMatch[1]);
            const inner = formMatch[2];
            const inputs = [...inner.matchAll(/<input\b[^>]*>/gi)].map((m) => inputAttrs(m[0]));
            const pass = inputs.find((i) => (i.type ?? "").toLowerCase() === "password" && i.name);
            if (!pass)
                continue;
            const textInputs = inputs.filter((i) => {
                const ty = (i.type ?? "text").toLowerCase();
                return i.name && ty !== "password" && ty !== "submit" && ty !== "button" && ty !== "hidden" && ty !== "checkbox" && ty !== "radio";
            });
            const user = textInputs.find((i) => /user|email|login|account|name/i.test(i.name)) ??
                textInputs.find((i) => /email|text/i.test((i.type ?? "text").toLowerCase())) ??
                textInputs[0];
            let url = page.finalUrl;
            try {
                url = new URL(formAttrs.action || page.finalUrl, page.finalUrl).toString();
            }
            catch { /* keep page url */ }
            return { url, userField: user?.name ?? "username", passField: pass.name };
        }
    }
    return null;
}
async function verifyPaths(base, hits, cap = 25) {
    const top = hits.slice(0, cap);
    const rest = hits.slice(cap).map((h) => ({ ...h, note: "" }));
    const verified = await mapLimit(top, 5, async (h) => {
        if (h.status !== 200)
            return { ...h, note: "" };
        const page = await fetchTextCapped(base.replace(/\/+$/, "") + h.path, 6000, 65536);
        if (!page)
            return { ...h, note: "" };
        const m = page.text.match(/(password|passwd|api[_-]?key|secret|access[_-]?key|private key|BEGIN [A-Z ]*PRIVATE KEY|connection string|stack trace|Traceback \(most recent call last\)|debug mode|Index of \/|parent directory)/i);
        const note = m ? `content looks sensitive (matched "${m[1]}", ${page.contentType || "unknown type"})` : "";
        return { ...h, note };
    });
    return [...verified, ...rest];
}
async function followUpSubdomains(hosts, cap = 20) {
    const results = await mapLimit(hosts.slice(0, cap), 5, async (host) => {
        for (const scheme of ["https", "http"]) {
            const url = `${scheme}://${host}/`;
            const page = await fetchTextCapped(url, 6000, 65536);
            if (page && page.status < 500) {
                const tm = page.text.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
                const title = tm ? tm[1].replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim().slice(0, 80) : "";
                return { host, url: page.finalUrl, status: page.status, title, server: page.server };
            }
        }
        return null;
    });
    return results.filter((r) => r !== null);
}
// ---------------- active service checks (Max + authorised, opt-in) ----------------
function sleep(ms) {
    return new Promise((res2) => setTimeout(res2, ms));
}
async function tcpTalk(host, port, writes) {
    return new Promise((resolve) => {
        let buf = "";
        let done = false;
        const finish = () => {
            if (done)
                return;
            done = true;
            try {
                sock.destroy();
            }
            catch { /* ignore */ }
            resolve(buf);
        };
        const sock = node_net_1.default.createConnection({ host, port });
        sock.setTimeout(6000, finish);
        sock.on("error", finish);
        sock.on("close", finish);
        sock.on("data", (d) => { buf += d.toString(); if (buf.length > 8192)
            buf = buf.slice(0, 8192); });
        (async () => {
            for (const w of writes) {
                await sleep(w.delay);
                if (done)
                    return;
                try {
                    sock.write(w.data);
                }
                catch {
                    finish();
                    return;
                }
            }
            // brief settle window for the final reply
            await sleep(700);
            finish();
        })().catch(finish);
    });
}
/** FTP anonymous-login probe: benign, standard authorised-audit check. */
async function checkFtpAnonymous(host, port = 21) {
    const buf = await tcpTalk(host, port, [
        { delay: 500, data: "USER anonymous\r\n" },
        { delay: 600, data: "PASS lab@lab.local\r\n" },
    ]);
    if (/^230/m.test(buf))
        return { found: true, detail: "server accepted anonymous login (230)" };
    if (/530|500|421/.test(buf))
        return { found: false, detail: "anonymous login refused" };
    return { found: false, detail: buf ? `unexpected reply: ${buf.replace(/\s+/g, " ").slice(0, 80)}` : "no FTP dialogue (port closed/filed)" };
}
/** Redis unauthenticated check: PING answered without AUTH. */
async function checkRedisNoAuth(host, port = 6379) {
    const buf = await tcpTalk(host, port, [{ delay: 300, data: "PING\r\n" }]);
    if (/\+PONG/.test(buf))
        return { found: true, detail: "PING answered +PONG without authentication" };
    if (/NOAUTH|ERR .*auth/i.test(buf))
        return { found: false, detail: "server requires authentication (NOAUTH)" };
    return { found: false, detail: buf ? `unexpected reply: ${buf.replace(/\s+/g, " ").slice(0, 80)}` : "no reply to PING" };
}
/** Elasticsearch unauthenticated HTTP check. */
async function checkElasticNoAuth(host, port = 9200) {
    try {
        const ctl = new AbortController();
        const t = setTimeout(() => ctl.abort(), 5000);
        let res;
        try {
            res = await (0, net_1.proxyFetch)(`http://${host}:${port}/`, { headers: { "user-agent": UA }, signal: ctl.signal });
        }
        finally {
            clearTimeout(t);
        }
        const text = await res.text().catch(() => "");
        if (res.status === 200 && /"cluster_name"|"tagline"\s*:\s*"You Know, for Search"/i.test(text)) {
            return { found: true, detail: "cluster info readable without credentials (HTTP 200)" };
        }
        if (res.status === 401 || res.status === 403)
            return { found: false, detail: `authentication required (HTTP ${res.status})` };
        return { found: false, detail: `HTTP ${res.status}` };
    }
    catch (e) {
        return { found: false, detail: `no HTTP response (${String(e?.message ?? e).slice(0, 60)})` };
    }
}
/** SMTP open-relay probe: can this server relay mail to an external address? */
async function checkSmtpOpenRelay(host, port = 25) {
    const buf = await tcpTalk(host, port, [
        { delay: 500, data: "EHLO lab.local\r\n" },
        { delay: 600, data: "MAIL FROM:<lab@lab.local>\r\n" },
        { delay: 600, data: "RCPT TO:<external@example.com>\r\n" },
        { delay: 300, data: "RSET\r\nQUIT\r\n" },
    ]);
    const accepts = (buf.match(/^250[ -]/gm) ?? []).length;
    if (/^220 /m.test(buf) && accepts >= 3 && !/^5\d\d[ -]/m.test(buf)) {
        return { found: true, detail: "server accepted an external recipient (250) — open relay risk" };
    }
    if (/^220 /m.test(buf))
        return { found: false, detail: "external recipient refused" };
    return { found: false, detail: buf ? `no SMTP dialogue: ${buf.replace(/\s+/g, " ").slice(0, 80)}` : "no SMTP response" };
}
/** Memcached unauthenticated stats probe (TCP mode). */
async function checkMemcached(host, port = 11211) {
    const buf = await tcpTalk(host, port, [{ delay: 300, data: "stats\r\n" }]);
    if (/STAT (pid|version|uptime|pointer_size)/.test(buf)) {
        return { found: true, detail: "stats readable without authentication" };
    }
    return { found: false, detail: buf ? "no stats reply (auth required or not memcached)" : "no response" };
}
/** Docker remote API unauthenticated check (tcp/2375). */
async function checkDockerApi(host, port = 2375) {
    try {
        const ctl = new AbortController();
        const t = setTimeout(() => ctl.abort(), 5000);
        let res;
        try {
            res = await (0, net_1.proxyFetch)(`http://${host}:${port}/version`, { headers: { "user-agent": UA }, signal: ctl.signal });
        }
        finally {
            clearTimeout(t);
        }
        const text = await res.text().catch(() => "");
        if (res.status === 200 && /"ApiVersion"|"Version"/.test(text)) {
            return { found: true, detail: "Docker API /version readable without auth — remote code execution risk" };
        }
        return { found: false, detail: `HTTP ${res.status}${res.status === 401 || res.status === 403 ? " (auth required)" : ""}` };
    }
    catch (e) {
        return { found: false, detail: `no response (${String(e?.message ?? e).slice(0, 60)})` };
    }
}
/** FTP credential check for hacker-mode reuse: 230 = accepted. */
async function checkFtpLogin(host, port, pairs, maxAttempts = 6) {
    const list = pairs.filter((c) => c.user && c.pass).slice(0, Math.max(1, maxAttempts));
    for (const c of list) {
        const buf = await tcpTalk(host, port, [
            { delay: 400, data: `USER ${c.user}\r\n` },
            { delay: 500, data: `PASS ${c.pass}\r\n` },
        ]);
        if (/^230/m.test(buf))
            return { found: true, detail: `FTP login accepted for ${c.user} (230)`, pair: c };
    }
    return { found: false, detail: `no working FTP credentials (${list.length} tried)` };
}
/** Redis AUTH check with candidate passwords from the credential vault. */
async function checkRedisAuth(host, port, passwords, maxAttempts = 6) {
    const list = [...new Set(passwords.filter((pw) => pw && !/[\s\r\n]/.test(pw)))].slice(0, Math.max(1, maxAttempts));
    for (const pw of list) {
        const buf = await tcpTalk(host, port, [
            { delay: 300, data: `AUTH ${pw}\r\n` },
            { delay: 400, data: "PING\r\n" },
        ]);
        if (/\+OK/.test(buf) && /\+PONG/.test(buf))
            return { found: true, detail: "Redis AUTH accepted a vault password \u2014 PING answered +PONG", password: pw };
    }
    return { found: false, detail: `no working Redis password (${list.length} tried)` };
}
/** SMTP AUTH LOGIN check with lab pairs (235 = accepted). */
async function checkSmtpLogin(host, port, pairs, maxAttempts = 4) {
    const list = pairs.filter((c) => c.user && c.pass).slice(0, Math.max(1, maxAttempts));
    for (const c of list) {
        const buf = await tcpTalk(host, port, [
            { delay: 400, data: "EHLO lab.local\r\n" },
            { delay: 500, data: "AUTH LOGIN\r\n" },
            { delay: 400, data: `${Buffer.from(c.user).toString("base64")}\r\n` },
            { delay: 400, data: `${Buffer.from(c.pass).toString("base64")}\r\n` },
        ]);
        if (/^235/m.test(buf))
            return { found: true, detail: `SMTP AUTH accepted for ${c.user} (235)`, pair: c };
    }
    return { found: false, detail: `SMTP AUTH refused (${list.length} tried)` };
}
/**
 * DNS zone-transfer (AXFR) probe: hand-built DNS packet (type 252) over UDP
 * to the domain's authoritative NS. Large zones normally need TCP, so a
 * truncated answer (TC bit) also counts as transfer permitted.
 */
async function checkZoneTransfer(domain) {
    try {
        const nss = await resolveNsAware(domain);
        if (!nss.length)
            return { found: false, detail: "no NS records" };
        const nsHost = nss[0].replace(/\.$/, "");
        let server = nsHost;
        try {
            const ips = await resolve4Aware(nsHost);
            if (ips.length)
                server = ips[0];
        }
        catch { /* fall back to hostname */ }
        const labels = domain.replace(/\.$/, "").split(".").filter(Boolean)
            .map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l, "utf8")]));
        const header = Buffer.alloc(12);
        header.writeUInt16BE(Math.floor(Math.random() * 65535), 0);
        header.writeUInt16BE(0x0100, 2);
        header.writeUInt16BE(1, 4);
        const tail = Buffer.from([0x00, 0x00, 0xfc, 0x00, 0x01]); // AXFR, IN
        const packet = Buffer.concat([header, ...labels, tail]);
        return await new Promise((resolve) => {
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
            const timer = setTimeout(() => finish(false, `no AXFR answer from ${nsHost}`), 4000);
            sock.on("error", () => { clearTimeout(timer); finish(false, `AXFR unreachable at ${nsHost}`); });
            sock.on("message", (msg) => {
                clearTimeout(timer);
                if (msg.length < 12)
                    return finish(false, "malformed DNS response");
                const flags = msg.readUInt16BE(2);
                const ancount = msg.readUInt16BE(6);
                const rcode = flags & 0x000f;
                const truncated = (flags & 0x0200) !== 0;
                if (rcode !== 0)
                    return finish(false, `AXFR refused by ${nsHost} (rcode ${rcode})`);
                if (ancount > 1 || truncated) {
                    return finish(true, `zone transfer permitted by ${nsHost}: ${ancount} answer record(s)${truncated ? ", truncated (TCP would continue)" : ""}`);
                }
                return finish(false, `AXFR returned no records from ${nsHost}`);
            });
            sock.bind(0, () => {
                try {
                    sock.send(packet, 53, server);
                }
                catch {
                    clearTimeout(timer);
                    finish(false, "AXFR send failed");
                }
            });
        });
    }
    catch (e) {
        return { found: false, detail: `AXFR check failed (${String(e?.message ?? e).slice(0, 80)})` };
    }
}
