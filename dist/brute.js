"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.SENSITIVE_PATH_HINTS = void 0;
exports.mapLimit = mapLimit;
exports.bruteSubdomains = bruteSubdomains;
exports.brutePaths = brutePaths;
exports.bruteLogin = bruteLogin;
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
    "phpinfo", "actuator/env", ".npmrc",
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
