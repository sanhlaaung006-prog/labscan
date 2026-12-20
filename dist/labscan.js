#!/usr/bin/env node
"use strict";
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
// LabScope (TypeScript) — authorised lab/CTF security auditor.
// Usage: labscan <website|domain|IP> [--effort 1|2|3] [--authorised]
//        [--brute-login] [--creds file] [--login-url URL] [--json f] [--md f]
const node_fs_1 = require("node:fs");
const report_1 = require("./report");
const netx = __importStar(require("./net"));
const httpx = __importStar(require("./http"));
const brute = __importStar(require("./brute"));
const wordlists_1 = require("./wordlists");
function usage() {
    return [
        "LabScope — authorised lab/CTF security auditor",
        "",
        "USAGE",
        "  labscan <website|domain|IP> [options]",
        "",
        "OPTIONS",
        "  --effort 1|2|3        depth: 1 quick recon · 2 standard (+fingerprint, probes)",
        "                        3 deep (+subdomain/path brute force) [default 2]",
        "  --authorised          confirm you own the target or have written permission",
        "                        (required for brute-force phases at effort 3)",
        "  --brute-login         also try default/lab credentials on the login form",
        "                        (bounded, throttled; needs --authorised)",
        "  --creds <file>        user:pass per line for --brute-login",
        "  --login-url <url>     login form URL (default: <target>/login)",
        "  --user-field <name>   login form username field [username]",
        "  --pass-field <name>   login form password field [password]",
        "  --json <file>         also write JSON report",
        "  --md <file>           also write Markdown report",
        "  --timeout <ms>        per-connection timeout [900]",
        "  -h, --help            this help",
        "",
        "EXAMPLES",
        "  labscan example.com --effort 1",
        "  labscan https://lab.local:8443 --effort 2",
        "  labscan ctf.local --effort 3 --authorised --brute-login",
    ].join("\n");
}
function parseArgs(argv) {
    const a = {
        effort: 2, authorised: false, bruteLogin: false,
        userField: "username", passField: "password", timeoutMs: 900,
    };
    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        const next = () => argv[++i] ?? "";
        switch (arg) {
            case "-h":
            case "--help":
                console.log(usage());
                process.exit(0);
                break;
            case "--effort":
                a.effort = Math.min(3, Math.max(1, parseInt(next(), 10) || 2));
                break;
            case "--authorised":
            case "--authorized":
                a.authorised = true;
                break;
            case "--brute-login":
                a.bruteLogin = true;
                break;
            case "--creds":
                a.credsFile = next();
                break;
            case "--login-url":
                a.loginUrl = next();
                break;
            case "--user-field":
                a.userField = next();
                break;
            case "--pass-field":
                a.passField = next();
                break;
            case "--json":
                a.json = next();
                break;
            case "--md":
                a.md = next();
                break;
            case "--timeout":
                a.timeoutMs = parseInt(next(), 10) || 900;
                break;
            default:
                if (arg.startsWith("--effort="))
                    a.effort = Math.min(3, Math.max(1, parseInt(arg.slice(9), 10) || 2));
                else if (arg.startsWith("--")) {
                    console.error(`unknown option: ${arg}`);
                    process.exit(2);
                }
                else if (!a.target)
                    a.target = arg;
                else {
                    console.error(`unexpected argument: ${arg}`);
                    process.exit(2);
                }
        }
    }
    return a;
}
function parseTarget(raw) {
    let scheme = null;
    let port = -1;
    let rest = raw.trim();
    const m = rest.match(/^([a-z][a-z0-9+.-]*):\/\//i);
    if (m) {
        scheme = m[1].toLowerCase();
        rest = rest.slice(m[0].length);
    }
    rest = rest.split(/[/?#]/)[0];
    const at = rest.lastIndexOf("@");
    if (at >= 0)
        rest = rest.slice(at + 1);
    let host = rest;
    if (rest.startsWith("[")) {
        const end = rest.indexOf("]");
        host = rest.slice(1, end > 0 ? end : undefined);
        const tail = rest.slice(end + 1);
        if (tail.startsWith(":")) {
            const p = parseInt(tail.slice(1), 10);
            if (!Number.isNaN(p))
                port = p;
        }
    }
    else {
        const colon = rest.lastIndexOf(":");
        if (colon > 0) {
            const p = parseInt(rest.slice(colon + 1), 10);
            if (!Number.isNaN(p)) {
                port = p;
                host = rest.slice(0, colon);
            }
        }
    }
    return { display: raw.trim(), host, scheme, port, isIp: netx.isIp(host) ? (host.includes(":") ? 6 : 4) : 0 };
}
function hostForUrl(host) {
    return host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
}
async function geoLookup(r, ip) {
    try {
        const res = await fetch(`http://ip-api.com/json/${ip}?fields=status,country,regionName,city,isp,org,as`, {
            signal: AbortSignal.timeout(5000),
        });
        if (!res.ok)
            return;
        const j = (await res.json());
        const parts = [];
        if (j.country)
            parts.push(j.country);
        if (j.city)
            parts.push(j.city);
        if (j.isp)
            parts.push(`ISP: ${j.isp}`);
        if (j.org)
            parts.push(`Org: ${j.org}`);
        if (j.as)
            parts.push(j.as);
        if (parts.length)
            r.info("IP info", "Geolocation / network", parts.join(" · "));
    }
    catch { /* best effort */ }
}
async function main() {
    const args = parseArgs(process.argv.slice(2));
    if (!args.target) {
        console.error(usage());
        process.exit(2);
    }
    const t0 = Date.now();
    const target = parseTarget(args.target);
    const r = new report_1.Report();
    r.header =
        `LabScope — authorised lab/CTF security audit\n` +
            `Target: ${target.display}   Host: ${target.host}\n` +
            `Date: ${new Date().toISOString()}\n` +
            `Effort: L${args.effort}${args.authorised ? " · authorised=YES" : " · authorised=no (brute phases gated off)"}`;
    const step = (m) => console.error(`▸ ${m}`);
    // ---- 1. DNS ----
    step("DNS records");
    let dnsInfo;
    if (target.isIp) {
        const rev = await netx.resolveAll(target.host).catch(() => null);
        dnsInfo = rev ?? { a: [], aaaa: [], cname: [], mx: [], ns: [], txt: [], ptr: [] };
        if (target.isIp === 4 && !dnsInfo.a.includes(target.host))
            dnsInfo.a = [target.host, ...dnsInfo.a];
        if (target.isIp === 6 && !dnsInfo.aaaa.includes(target.host))
            dnsInfo.aaaa = [target.host, ...dnsInfo.aaaa];
    }
    else {
        dnsInfo = await netx.resolveAll(target.host);
    }
    const DNS = "DNS";
    if (!target.isIp) {
        if (dnsInfo.a.length)
            r.info(DNS, "A records", dnsInfo.a.join(", "));
        if (dnsInfo.aaaa.length)
            r.info(DNS, "AAAA records", dnsInfo.aaaa.join(", "));
        if (dnsInfo.cname.length)
            r.info(DNS, "CNAME", dnsInfo.cname.join(", "));
        if (!dnsInfo.a.length && !dnsInfo.aaaa.length)
            r.fail(DNS, "No A/AAAA records", "domain may not resolve publicly");
    }
    else {
        r.info(DNS, "IP literal", target.host);
    }
    if (dnsInfo.ptr.length)
        r.info(DNS, "PTR", dnsInfo.ptr.join(", "));
    if (dnsInfo.mx.length)
        r.info(DNS, "MX records", dnsInfo.mx.map((m) => `${m.priority} ${m.exchange}`).join(", "));
    if (dnsInfo.ns.length)
        r.info(DNS, "NS records", dnsInfo.ns.join(", "));
    if (dnsInfo.txt.length) {
        const txt = dnsInfo.txt.map((parts) => parts.join(""));
        r.info(DNS, "TXT records", txt.join(" | ").slice(0, 300));
    }
    const ips = [...dnsInfo.a, ...dnsInfo.aaaa];
    if (!ips.length && !target.isIp) {
        const found = await netx.lookupAll(target.host);
        ips.push(...found);
    }
    if (!ips.length) {
        r.fail(DNS, "Host does not resolve", "check target spelling / network");
        r.info("Result", "Scan stopped", "no IP address to test");
        finish(r, args, target, t0, 1);
        return;
    }
    const ip = ips[0];
    // ---- 2. WHOIS + geo ----
    step("WHOIS + IP info");
    const whois = await netx.whoisLookup(target.host);
    if (whois.length)
        for (const line of whois)
            r.info("WHOIS", line, "");
    else
        r.info("WHOIS", "WHOIS unavailable", "no data returned (timeout / rate-limit / unknown TLD)");
    await geoLookup(r, ip);
    // ---- 3. Ports ----
    step(`port scan (${ip})`);
    const portList = args.effort === 1 ? netx.TOP_PORTS : [...netx.TOP_PORTS, ...netx.EXTRA_PORTS];
    const open = await netx.scanPorts(ip, portList, args.timeoutMs, 64);
    const openPorts = new Set(open.map((o) => o.port));
    if (!open.length) {
        r.info("Ports", `No scanned ports open`, `${portList.length} ports checked on ${ip}`);
    }
    else {
        r.info("Ports", `${open.length} of ${portList.length} scanned ports open`, `target ${ip}`);
        for (const o of open) {
            const parts = [];
            const note = netx.severityNote(o.port);
            if (note)
                parts.push(note);
            if (o.banner)
                parts.push(`banner: ${o.banner}`);
            else
                parts.push("no banner received (may be filtered/proxied)");
            r.add(netx.severityForPort(o.port), "Ports", `Port ${o.port}/tcp open${o.service ? ` (${o.service})` : ""}`, parts.join(" · "));
        }
    }
    // ---- 4. HTTP / TLS ----
    step("HTTP + TLS audit");
    let scheme = null;
    let port = target.port;
    if (port > 0)
        scheme = target.scheme ?? (port === 443 ? "https" : "http");
    else if (openPorts.has(443)) {
        scheme = "https";
        port = 443;
    }
    else if (openPorts.has(80)) {
        scheme = "http";
        port = 80;
    }
    else if (target.scheme) {
        scheme = target.scheme;
        port = scheme === "https" ? 443 : 80;
    }
    let baseUrl = null;
    if (scheme) {
        const defPort = scheme === "https" ? 443 : 80;
        baseUrl = `${scheme}://${hostForUrl(target.host)}${port === defPort ? "" : ":" + port}`;
        const out = await httpx.httpAudit(r, scheme, target.host, port, args.effort);
        if (scheme === "https")
            await httpx.tlsAudit(r, target.host, port);
        if (out)
            baseUrl = out.finalUrl.replace(/\/+$/, "");
        // quick exposure probes (effort >= 2)
        if (args.effort >= 2 && out) {
            for (const p of ["/.git/HEAD", "/.env"]) {
                try {
                    const res = await fetch(baseUrl + p, { redirect: "manual", headers: { "user-agent": "LabScope/1.0" } });
                    try {
                        await res.body?.cancel();
                    }
                    catch { /* ignore */ }
                    if (res.status === 200)
                        r.fail("Exposure", `Exposed: ${p}`, "sensitive file reachable (HTTP 200)");
                    else
                        r.info("Exposure", `${p} -> ${res.status}`, "");
                }
                catch { /* ignore */ }
            }
        }
    }
    else {
        r.info("HTTP", "No HTTP/HTTPS service found", `neither 80 nor 443 open on ${ip}`);
    }
    // ---- 5. Brute-force phases (effort 3, authorised only) ----
    if (args.effort >= 3) {
        step("brute-force phases (effort 3)");
        if (!args.authorised) {
            r.warn("Brute force", "Skipped — authorisation required", "re-run with --authorised (lab/CTF or written permission only)");
        }
        else {
            if (!target.isIp) {
                step(`subdomain brute force (${wordlists_1.SUBDOMAINS.length} words)`);
                const subs = await brute.bruteSubdomains(target.host, wordlists_1.SUBDOMAINS, 40);
                if (subs.wildcard) {
                    r.warn("Brute force", "Wildcard DNS detected", "all subdomains may resolve — results unreliable");
                }
                for (const s of subs.found)
                    r.info("Brute force", `Subdomain ${s.host}`, s.ips.join(", "));
                r.info("Brute force", "Subdomain brute done", `${subs.found.length} found of ${subs.tried} tried`);
            }
            else {
                r.info("Brute force", "Subdomain brute skipped", "target is an IP literal");
            }
            if (baseUrl) {
                step(`path brute force (${wordlists_1.PATHS_BIG.length} paths)`);
                const paths = await brute.brutePaths(baseUrl, wordlists_1.PATHS_BIG, 15);
                for (const h of paths.hits) {
                    const sensitive = brute.SENSITIVE_PATH_HINTS.some((s) => h.path.toLowerCase().includes(s));
                    const title = `Path ${h.path} -> ${h.status}`;
                    if (sensitive && h.status === 200)
                        r.fail("Brute force", title, "sensitive path exposed");
                    else if (h.status === 200)
                        r.info("Brute force", title, h.len >= 0 ? `${h.len} bytes` : "");
                    else
                        r.info("Brute force", title, "");
                }
                r.info("Brute force", "Path brute done", `${paths.hits.length} interesting of ${paths.tried} tried (${paths.suppressed} soft-404 suppressed)`);
            }
            if (args.bruteLogin) {
                step("login brute force (bounded, throttled)");
                const loginUrl = args.loginUrl ?? (baseUrl ? `${baseUrl}/login` : null);
                if (!loginUrl) {
                    r.warn("Brute force", "Login brute skipped", "no HTTP base URL — pass --login-url");
                }
                else {
                    let pairs = wordlists_1.CREDS_DEFAULT;
                    if (args.credsFile) {
                        try {
                            const text = (0, node_fs_1.readFileSync)(args.credsFile, "utf8");
                            pairs = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean)
                                .filter((l) => !l.startsWith("#"))
                                .map((l) => {
                                const i = l.indexOf(":");
                                return i >= 0 ? { user: l.slice(0, i), pass: l.slice(i + 1) } : { user: l, pass: "" };
                            });
                        }
                        catch (e) {
                            r.fail("Brute force", "Creds file unreadable", String(e.message ?? e));
                        }
                    }
                    const res = await brute.bruteLogin(loginUrl, pairs, {
                        maxAttempts: 120, delayMs: 250, userField: args.userField, passField: args.passField,
                    });
                    if (res.found) {
                        r.fail("Brute force", "Weak/default credentials work", `${res.found.user}:${res.found.pass} at ${loginUrl} (tried ${res.tried})`);
                    }
                    else {
                        r.info("Brute force", "No default credentials worked", `tried ${res.tried} at ${loginUrl}`);
                    }
                }
            }
        }
    }
    finish(r, args, {
        display: target.display, host: target.host, scheme: scheme ?? "", port,
        isIp: target.isIp,
    }, t0, 0);
}
function finish(r, args, target, t0, code) {
    const color = !!process.stdout.isTTY && !process.env.NO_COLOR;
    console.log(r.toText(color));
    const meta = {
        target: target.display, host: target.host, effort: args.effort,
        authorised: args.authorised, date: new Date().toISOString(),
        durationSec: Math.round((Date.now() - t0) / 100) / 10,
    };
    if (args.json) {
        (0, node_fs_1.writeFileSync)(args.json, r.toJSON(meta));
        console.error(`▸ JSON report: ${args.json}`);
    }
    if (args.md) {
        (0, node_fs_1.writeFileSync)(args.md, r.toMarkdown(meta));
        console.error(`▸ Markdown report: ${args.md}`);
    }
    console.error(`▸ done in ${((Date.now() - t0) / 1000).toFixed(1)}s`);
    process.exit(code);
}
main().catch((e) => {
    console.error("fatal:", e);
    process.exit(1);
});
