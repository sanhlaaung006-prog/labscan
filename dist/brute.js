"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.SENSITIVE_PATH_HINTS = void 0;
exports.mapLimit = mapLimit;
exports.bruteSubdomains = bruteSubdomains;
exports.brutePaths = brutePaths;
exports.bruteLogin = bruteLogin;
exports.discoverLoginForm = discoverLoginForm;
exports.verifyPaths = verifyPaths;
exports.followUpSubdomains = followUpSubdomains;
const node_dns_1 = require("node:dns");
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
async function bruteSubdomains(domain, words, concurrency = 40) {
    let wildcard = false;
    try {
        const probe = `zz${Math.random().toString(36).slice(2, 10)}.${domain}`;
        await node_dns_1.promises.resolve4(probe);
        wildcard = true;
    }
    catch { /* no wildcard */ }
    const found = [];
    await mapLimit(words, concurrency, async (w) => {
        const host = `${w}.${domain}`;
        try {
            const ips = await node_dns_1.promises.resolve4(host);
            if (ips.length)
                found.push({ host, ips });
            return;
        }
        catch { /* try v6 */ }
        try {
            const ips6 = await node_dns_1.promises.resolve6(host);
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
        const res = await fetch(url, {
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
                res = await fetch(loginUrl, {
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
        const res = await fetch(url, { headers: { "user-agent": UA }, signal: ctl.signal });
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
        const m = page.text.match(/(password|passwd|api[_-]?key|secret|access[_-]?key|private key|BEGIN [A-Z ]*PRIVATE KEY|connection string|stack trace|Traceback \(most recent call last\)|debug mode)/i);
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
