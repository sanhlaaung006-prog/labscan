"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.isPrivateHost = isPrivateHost;
exports.fetchChain = fetchChain;
exports.httpAudit = httpAudit;
exports.tlsAudit = tlsAudit;
const net_1 = require("./net");
const UA = "LabScope/1.0 (+authorised lab scanner)";
async function fetchT(url, init = {}, ms = 10000) {
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), ms);
    try {
        const headers = { "user-agent": UA };
        const h = init.headers;
        if (h)
            Object.assign(headers, h);
        return await fetch(url, { ...init, headers, signal: ctl.signal });
    }
    finally {
        clearTimeout(t);
    }
}
function isPrivateHost(host) {
    const h = host.toLowerCase();
    if (h === "localhost" || h.endsWith(".local") || h === "::1")
        return true;
    if (h.startsWith("10.") || h.startsWith("192.168.") || h.startsWith("127."))
        return true;
    if (h.startsWith("172.")) {
        const second = parseInt(h.split(".")[1] ?? "", 10);
        return second >= 16 && second <= 31;
    }
    return false;
}
async function fetchChain(startUrl, maxHops = 5) {
    let url = startUrl;
    let last = null;
    let exceeded = false;
    for (let hop = 0; hop <= maxHops; hop++) {
        const res = await fetchT(url, { redirect: "manual" });
        last = res;
        if (res.status >= 300 && res.status < 400) {
            const loc = res.headers.get("location");
            if (loc) {
                try {
                    await res.body?.cancel();
                }
                catch { /* ignore */ }
                if (hop === maxHops) {
                    exceeded = true;
                    break;
                }
                url = new URL(loc, url).toString();
                continue;
            }
        }
        break;
    }
    if (!last)
        throw new Error("no response");
    return { finalUrl: url, status: last.status, headers: last.headers, hopCount: 0, exceeded };
}
function headerAudit(r, h, https) {
    const S = "Security headers";
    const hsts = h.get("strict-transport-security");
    if (https) {
        if (!hsts)
            r.warn(S, "HSTS missing", "Strict-Transport-Security not present");
        else {
            let maxAge = -1;
            for (const part of hsts.split(";")) {
                const p = part.trim().toLowerCase();
                if (p.startsWith("max-age=")) {
                    const n = parseInt(p.slice(8), 10);
                    if (!Number.isNaN(n))
                        maxAge = n;
                }
            }
            if (maxAge >= 31536000)
                r.pass(S, "HSTS enabled", `max-age=${maxAge}`);
            else
                r.warn(S, "HSTS max-age too short", hsts);
        }
    }
    const csp = h.get("content-security-policy");
    if (!csp)
        r.warn(S, "Content-Security-Policy missing", "");
    else
        r.pass(S, "Content-Security-Policy present", trim(csp, 90));
    const xfo = h.get("x-frame-options");
    const frameByCsp = !!csp && csp.toLowerCase().includes("frame-ancestors");
    if (!xfo && !frameByCsp)
        r.warn(S, "No clickjacking protection", "missing X-Frame-Options and CSP frame-ancestors");
    else if (xfo)
        r.pass(S, `X-Frame-Options: ${xfo}`, "");
    else
        r.pass(S, "CSP frame-ancestors present", "");
    const xcto = h.get("x-content-type-options");
    if (xcto && xcto.trim().toLowerCase() === "nosniff")
        r.pass(S, "X-Content-Type-Options: nosniff", "");
    else if (!xcto)
        r.warn(S, "X-Content-Type-Options missing", "");
    else
        r.warn(S, "X-Content-Type-Options wrong value", xcto);
    const rp = h.get("referrer-policy");
    if (!rp)
        r.info(S, "Referrer-Policy missing", "low risk");
    else
        r.pass(S, `Referrer-Policy: ${rp}`, "");
    const pp = h.get("permissions-policy");
    if (!pp)
        r.info(S, "Permissions-Policy missing", "low risk");
    else
        r.pass(S, "Permissions-Policy present", trim(pp, 90));
}
function cookieAudit(r, h) {
    let setCookies = [];
    const anyH = h;
    if (typeof anyH.getSetCookie === "function")
        setCookies = anyH.getSetCookie();
    else {
        const single = h.get("set-cookie");
        if (single)
            setCookies = [single];
    }
    if (setCookies.length === 0) {
        r.info("Cookies", "No cookies set by server", "");
        return;
    }
    for (const sc of setCookies) {
        const low = sc.toLowerCase();
        const name = sc.includes("=") ? sc.slice(0, sc.indexOf("=")).trim() : sc.trim();
        const missing = [];
        if (!low.includes("secure"))
            missing.push("Secure");
        if (!low.includes("httponly"))
            missing.push("HttpOnly");
        if (!low.includes("samesite="))
            missing.push("SameSite");
        if (missing.length === 0)
            r.pass("Cookies", `Cookie '${name}' flags ok`, "Secure + HttpOnly + SameSite");
        else
            r.warn("Cookies", `Cookie '${name}' missing flags`, "missing: " + missing.join(", "));
    }
}
async function methodsProbe(r, url) {
    try {
        const o = await fetchT(url, { method: "OPTIONS" });
        const allow = o.headers.get("allow");
        try {
            await o.body?.cancel();
        }
        catch { /* ignore */ }
        if (allow) {
            r.info("HTTP", "OPTIONS Allow", `${allow} (status ${o.status})`);
            if (allow.toUpperCase().includes("TRACE"))
                r.warn("HTTP", "TRACE method advertised", "Allow header lists TRACE");
        }
    }
    catch { /* ignore */ }
    try {
        const t = await fetchT(url, { method: "TRACE" });
        try {
            await t.body?.cancel();
        }
        catch { /* ignore */ }
        if (t.status === 200)
            r.warn("HTTP", "HTTP TRACE enabled", "can aid XSS / header theft");
        else
            r.info("HTTP", "TRACE refused", `status ${t.status}`);
    }
    catch { /* ignore */ }
}
async function fingerprint(r, url, headers) {
    const techs = [];
    const server = headers.get("server");
    const powered = headers.get("x-powered-by");
    if (server)
        techs.push(`server: ${server}`);
    if (powered)
        techs.push(`x-powered-by: ${powered}`);
    try {
        const cl = parseInt(headers.get("content-length") ?? "", 10);
        if (!Number.isNaN(cl) && cl > 2_000_000) {
            if (techs.length)
                r.info("Fingerprint", techs.join(" · "), "body skipped (large)");
            return;
        }
        const res = await fetchT(url, {}, 12000);
        const body = await res.text();
        const sample = body.slice(0, 200000);
        const tests = [
            [/wp-content|wp-includes/i, "WordPress"],
            [/wp-json/i, "WordPress REST API"],
            [/sites\/default\/files|Drupal\.settings/i, "Drupal"],
            [/media\/jui\/|com_content/i, "Joomla"],
            [/_next\/static\//i, "Next.js"],
            [/__NUXT__/i, "Nuxt"],
            [/shopify/i, "Shopify"],
            [/ng-version=/i, "Angular"],
            [/turbo-stream|data-turbo/i, "Hotwire/Turbo"],
            [/laravel/i, "Laravel (strings)"],
            [/express/i, "Express (strings)"],
        ];
        for (const [re, name] of tests)
            if (re.test(sample))
                techs.push(name);
        const gen = sample.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i);
        if (gen)
            techs.push(`generator: ${gen[1]}`);
    }
    catch { /* ignore */ }
    if (techs.length)
        r.info("Fingerprint", techs.join(" · "), "");
    else
        r.info("Fingerprint", "No obvious tech fingerprint", "");
}
async function httpAudit(r, scheme, host, port, effort) {
    const hostUrl = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
    const defPort = scheme === "https" ? 443 : 80;
    const startUrl = `${scheme}://${hostUrl}${port === defPort ? "" : ":" + port}/`;
    let chain;
    try {
        chain = await fetchChain(startUrl);
    }
    catch (e) {
        r.fail("HTTP", "HTTP request failed", trim(String(e.message ?? e), 160));
        return null;
    }
    const { finalUrl, status, headers } = chain;
    if (chain.exceeded)
        r.warn("HTTP", "Too many redirects", "stopped after 5 hops");
    if (status >= 200 && status < 300)
        r.pass("HTTP", `HTTP ${status} — reachable`, finalUrl);
    else if (status >= 300 && status < 400)
        r.warn("HTTP", `HTTP ${status}`, "redirect-only response");
    else if (status >= 400 && status < 500)
        r.warn("HTTP", `HTTP ${status}`, "server responded (often normal for /)");
    else if (status >= 500)
        r.fail("HTTP", `HTTP ${status}`, "server error");
    else
        r.info("HTTP", `HTTP status ${status}`, "");
    const server = headers.get("server");
    if (server)
        r.info("HTTP", "Server header disclosed", server);
    else
        r.pass("HTTP", "Server header not disclosed", "");
    const httpsFinal = finalUrl.toLowerCase().startsWith("https://");
    if (!httpsFinal) {
        if (isPrivateHost(host))
            r.info("HTTP", "Plain HTTP (private/local target)", "");
        else
            r.warn("HTTP", "Plain HTTP — no TLS", "traffic unencrypted; no HSTS possible");
    }
    headerAudit(r, headers, httpsFinal);
    cookieAudit(r, headers);
    if (effort >= 2) {
        await methodsProbe(r, finalUrl);
        await fingerprint(r, finalUrl, headers);
    }
    return { finalUrl, status };
}
async function tlsAudit(r, host, port) {
    const S = "TLS";
    const info = await (0, net_1.tlsInfo)(host, port);
    if (!info) {
        r.fail(S, "TLS handshake failed", "could not establish TLS");
        return;
    }
    const proto = info.protocol;
    if (proto.startsWith("TLSv1.3") || proto.startsWith("TLSv1.2"))
        r.pass(S, `Protocol ${proto}`, "");
    else
        r.fail(S, `Weak protocol ${proto}`, "prefer TLS 1.2+");
    r.info(S, "Cipher", info.cipher);
    if (!info.authorized) {
        const err = info.authError.toUpperCase();
        if (err.includes("EXPIRED"))
            r.fail(S, "Certificate expired", info.authError);
        else if (err.includes("ALTNAME") || err.includes("HOSTNAME") || err.includes("CERT_COMMON")) {
            r.fail(S, "Certificate hostname mismatch", info.authError || "does not cover this host");
        }
        else if (err.includes("SELF_SIGNED") || err.includes("DEPTH_ZERO")) {
            r.warn(S, "Self-signed certificate", info.authError);
        }
        else {
            r.warn(S, "Certificate not fully trusted", info.authError || "authorization failed");
        }
    }
    const now = Date.now();
    const notAfter = Date.parse(info.validTo);
    if (!Number.isNaN(notAfter)) {
        const days = Math.floor((notAfter - now) / 86400000);
        if (days < 0)
            r.fail(S, "Certificate expired", `expired ${info.validTo}`);
        else if (days < 14)
            r.warn(S, "Certificate expires soon", `in ${days}d (${info.validTo})`);
        else
            r.pass(S, "Certificate valid", `until ${info.validTo} (${days}d)`);
    }
    if (info.issuer)
        r.info(S, "Issuer", trim(info.issuer, 110));
    if (info.subjectaltname)
        r.info(S, "Certificate names (SAN)", trim(info.subjectaltname, 220));
    else
        r.warn(S, "No Subject Alternative Names", "modern clients require SANs");
    if (info.fingerprint256)
        r.info(S, "SHA256 fingerprint", info.fingerprint256);
}
function trim(s, max) {
    return s.length > max ? s.slice(0, max) + "..." : s;
}
