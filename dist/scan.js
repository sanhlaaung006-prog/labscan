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
exports.parseTarget = parseTarget;
exports.effortName = effortName;
exports.runScan = runScan;
const netx = __importStar(require("./net"));
const httpx = __importStar(require("./http"));
const webexploit = __importStar(require("./webexploit"));
const apitest = __importStar(require("./apitest"));
const secretshunter = __importStar(require("./secretshunter"));
const cloudsec = __importStar(require("./cloudsec"));
const payloadlab = __importStar(require("./payloadlab"));
const aianalyst = __importStar(require("./aianalyst"));
const attacks = __importStar(require("./attacks"));
const techfingerprint = __importStar(require("./techfingerprint"));
const headerquality = __importStar(require("./headerquality"));
const mixedcontent = __importStar(require("./mixedcontent"));
const errorhandling = __importStar(require("./errorhandling"));
const openredirect = __importStar(require("./openredirect"));
const hostinjection = __importStar(require("./hostinjection"));
const dirlisting = __importStar(require("./dirlisting"));
const wellknown = __importStar(require("./wellknown"));
const emailsec = __importStar(require("./emailsec"));
const dnssecurity = __importStar(require("./dnssecurity"));
const serviceexposure = __importStar(require("./serviceexposure"));
const certintel = __importStar(require("./certintel"));
const tlsdeep = __importStar(require("./tlsdeep"));
const brute = __importStar(require("./brute"));
const operator_1 = require("./operator");
const device_1 = require("./device");
const proxy_1 = require("./proxy");
const config_1 = require("./config");
const reverse_1 = require("./reverse");
const importer_1 = require("./importer");
const packets = __importStar(require("./packets"));
const aiattack = __importStar(require("./aiattack"));
const researcher = __importStar(require("./researcher"));
const hacker = __importStar(require("./hacker"));
const hist = __importStar(require("./history"));
const wordlists_1 = require("./wordlists");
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
    const ipVer = netx.isIp(host) ? (host.includes(":") ? 6 : 4) : 0;
    return { display: raw.trim(), host, scheme, port, isIp: ipVer };
}
function effortName(e) {
    return e < 1.5 ? "LITE" : e < 2.5 ? "MEDIUM" : "MAX";
}
function hostForUrl(host) {
    return host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
}
async function geoLookup(r, ip) {
    try {
        const res = await netx.proxyFetch(`http://ip-api.com/json/${ip}?fields=status,country,regionName,city,isp,org,as`, { signal: AbortSignal.timeout(5000) });
        if (!res.ok)
            return null;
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
        if (!parts.length)
            return null;
        r.info("IP info", "Geolocation / network", parts.join(" · "));
        const who = j.org || j.isp || "unknown network";
        const where = [j.city, j.country].filter(Boolean).join(", ");
        return `${ip} is in ${where || "unknown location"}, run by ${who}${j.as ? ` (${j.as})` : ""}.`;
    }
    catch {
        return null;
    }
}
function parseCredsText(text) {
    return text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean)
        .filter((l) => !l.startsWith("#"))
        .map((l) => {
        const i = l.indexOf(":");
        return i >= 0 ? { user: l.slice(0, i), pass: l.slice(i + 1) } : { user: l, pass: "" };
    });
}
function buildSummary(r, t, f) {
    const s = [];
    if (t.isIp) {
        s.push(`Target is an IP address (${t.host}).`);
    }
    else if (f.ips.length) {
        const list = f.ips.slice(0, 3).join(", ") + (f.ips.length > 3 ? ` (+${f.ips.length - 3} more)` : "");
        s.push(`${t.host} points to ${list}.`);
    }
    if (f.cname)
        s.push(`It is an alias (CNAME) for ${f.cname}.`);
    if (f.geoSentence)
        s.push(f.geoSentence);
    if (f.checkedPorts > 0) {
        if (f.openPorts.length === 0) {
            s.push(`None of the ${f.checkedPorts} checked ports are open.`);
        }
        else {
            const names = f.openPorts.slice(0, 6).map((o) => `${o.port}${o.service ? ` (${o.service})` : ""}`);
            const more = f.openPorts.length > 6 ? ` (+${f.openPorts.length - 6} more)` : "";
            s.push(`${f.openPorts.length} open port${f.openPorts.length === 1 ? "" : "s"}: ${names.join(", ")}${more}.`);
            const risky = f.openPorts.filter((o) => netx.severityForPort(o.port) !== "INFO").slice(0, 2);
            for (const o of risky) {
                s.push(`Prime entry point: port ${o.port}${o.service ? ` (${o.service})` : ""} is open — ${netx.severityNote(o.port)}.`);
            }
        }
    }
    if (f.httpFinalUrl && f.httpStatus > 0) {
        const proto = f.httpFinalUrl.toLowerCase().startsWith("https://") ? "HTTPS" : "HTTP";
        s.push(`The website answered HTTP ${f.httpStatus} over ${proto}.`);
    }
    const headerWarns = r.findings.filter((x) => x.section === "Security headers" && x.sev === "WARN");
    const headerAny = r.findings.some((x) => x.section === "Security headers");
    if (headerAny) {
        if (headerWarns.length) {
            const names = headerWarns.slice(0, 4).map((x) => x.title.replace(/ missing$/, "").replace(/ too short$/, ""));
            s.push(`Defense gaps (headers): ${names.join(", ")} — attackers chain these.`);
        }
        else {
            s.push("Header defenses present — the XSS/clickjacking surface is reduced.");
        }
    }
    const tlsProto = r.findings.find((x) => x.section === "TLS" && x.title.startsWith("Protocol "));
    if (tlsProto)
        s.push(`Connection uses ${tlsProto.title.replace("Protocol ", "")}.`);
    const certBad = r.findings.find((x) => x.section === "TLS" && x.sev === "FAIL");
    if (certBad)
        s.push(`Certificate problem: ${certBad.title} — ${certBad.detail}`.trim());
    else {
        const certOk = r.findings.find((x) => x.section === "TLS" && x.title === "Certificate valid");
        if (certOk)
            s.push(`Certificate is valid (${certOk.detail}).`);
    }
    const exposed = r.findings.filter((x) => x.section === "Exposure" && x.sev === "FAIL");
    for (const x of exposed.slice(0, 3))
        s.push(`Loose file readable: ${x.title.replace("Exposed: ", "")} — grab it for secrets and source.`);
    if (f.subsFound) {
        if (f.wildcard)
            s.push("Wildcard DNS: every subdomain resolves, so brute-force results are unreliable.");
        else if (f.subsFound.length) {
            const list = f.subsFound.slice(0, 5).join(", ") + (f.subsFound.length > 5 ? ` (+${f.subsFound.length - 5} more)` : "");
            s.push(`Subdomain check (${f.subsTried} names): found ${list}.`);
        }
        else {
            s.push(`Subdomain check: ${f.subsTried} common names tested, none exist.`);
        }
    }
    if (f.subFollowChecked > 0)
        s.push(`Follow-up: ${f.subFollowChecked} discovered subdomain(s) answered on the web.`);
    if (f.pathTried > 0) {
        s.push(f.pathInteresting > 0
            ? `Path check: ${f.pathInteresting} loose path(s) found of ${f.pathTried} tried.`
            : `Path check: nothing loose found (${f.pathTried} paths tried).`);
    }
    if (f.loginFormUrl)
        s.push(`Login form discovered at ${f.loginFormUrl}.`);
    if (f.loginFound)
        s.push(`Login check: PENETRABLE — weak credentials accepted (${f.loginFound}). Account is yours.`);
    else if (f.loginTried > 0)
        s.push(`Login check: held firm — ${f.loginTried} default credential pair(s) refused.`);
    if (f.operatorActions > 0)
        s.push(`Smart operator applied ${f.operatorActions} targeted decision(s) during this scan.`);
    // Offensive verdict: what is penetrable, critical, weak — attacker's-eye framing.
    const counts = r.counts();
    const failCount = r.findings.filter((x) => x.sev === "FAIL").length;
    const warnCount = counts.WARN || 0;
    const firstFail = r.findings.find((x) => x.sev === "FAIL");
    if (firstFail) {
        s.push(`Critical hit: ${firstFail.title} is penetrable now${firstFail.detail ? ` — ${firstFail.detail}` : ""}.`);
    }
    const riskScore = Math.min(100, failCount * 20 + warnCount * 4);
    s.push(`Threat score ${riskScore}/100 — ${failCount} critical (exploitable) and ${warnCount} chained weaknesses.`);
    return s.slice(0, 12);
}
/**
 * Full scan pipeline. Fills `r` (header, findings, summary) and reports
 * progress via `step`. Returns 0 on completion, 1 if the host did not resolve.
 */
function reportReAnalysis(r, a) {
    r.info("Reverse engineering", `Sample ${a.name}`, `${a.format} · ${a.size} bytes · sha256 ${a.sha256.slice(0, 16)}… · entropy ${a.entropy.toFixed(2)} · ${a.stringsCount} strings`);
    if (a.entries.length)
        r.info("Reverse engineering", "Archive entries", `${a.entries.length} files (e.g. ${a.entries.slice(0, 4).join(", ")})`);
    if (a.permissions.length)
        r.info("Reverse engineering", "APK permissions referenced", a.permissions.slice(0, 10).join(", "));
    if (a.indicators.urls.length)
        r.info("Reverse engineering", "Embedded URLs", a.indicators.urls.slice(0, 5).join(" · "));
    if (a.indicators.ips.length)
        r.info("Reverse engineering", "Embedded IPs", a.indicators.ips.slice(0, 5).join(", "));
    if (a.indicators.secrets.length)
        r.fail("Reverse engineering", "Hardcoded secret indicators", a.indicators.secrets.join(" · "));
    if (a.indicators.suspicious.length) {
        r.add(a.highInterest ? "FAIL" : "WARN", "Reverse engineering", "Capability strings found", a.indicators.suspicious.join(" · "));
    }
    for (const n of a.notes)
        r.info("Reverse engineering", "Note", n);
    r.info("Reverse engineering", "RE triage verdict", a.verdict);
}
async function runScan(opts, r, step) {
    const scanStartedAt = Date.now();
    if (opts.requestDelayMs !== undefined)
        netx.setRequestGap(opts.requestDelayMs);
    if (opts.userAgent)
        netx.setUserAgent(opts.userAgent);
    const target = parseTarget(opts.target);
    r.header =
        `LabScope — authorised lab/CTF security audit\n` +
            `Target: ${target.display}   Host: ${target.host}\n` +
            `Date: ${new Date().toISOString()}\n` +
            `Effort: L${opts.effort} (${effortName(opts.effort)})${opts.authorised ? " · authorised=YES" : " · authorised=no (brute phases gated off)"}${opts.autoHack ? `\nMode: AUTONOMOUS HACK (${opts.autoHack}) \u2014 kill chain: recon \u2192 attack surface \u2192 exploitation \u2192 credential strikes \u2192 verdict` : ""}`;
    const facts = {
        ips: [], cname: null, geoSentence: null, checkedPorts: 0, openPorts: [],
        httpFinalUrl: null, httpStatus: 0, subsFound: null, subsTried: 0, wildcard: false,
        pathInteresting: 0, pathTried: 0, loginFound: null, loginTried: 0,
        subFollowChecked: 0, loginFormUrl: null, discoveredLogin: null, operatorActions: 0,
    };
    // ---- 0a. Anonymity: automatic proxy/VPN when the run starts ----
    const fileCfg = (0, config_1.loadConfig)();
    const pxMode = opts.proxyMode ?? fileCfg.proxyMode;
    netx.setDohUrl(opts.dohUrl ?? fileCfg.dohUrl ?? "");
    if (pxMode !== "off") {
        step("anonymity: starting proxy/VPN");
        const px = await (0, proxy_1.ensureProxy)({ mode: pxMode, url: opts.proxyUrl ?? fileCfg.proxyUrl });
        if (px.ok)
            r.info("Anonymity", "Proxy active — identity covered", px.detail);
        else
            r.warn("Anonymity", "Proxy failed — running direct", px.detail);
    }
    // ---- 0. Device capability check (root/packet tools vs non-root fallback) ----
    const caps = (0, device_1.getCapabilities)();
    step("device capability check");
    r.info("Device", caps.mode === "packet" ? "Packet-level tools available" : "Non-root fallback mode", caps.detail);
    const extTools = Object.entries(caps.tools).filter(([, v]) => v).map(([k]) => k);
    if (extTools.length)
        r.info("Device", "External tools found", extTools.join(", "));
    else
        r.info("Device", "External packet tools", "none found (nmap/tcpdump/tshark) — built-in TCP/UDP techniques in use");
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
    {
        if (!target.isIp) {
            if (dnsInfo.a.length)
                r.info(DNS, "A records", dnsInfo.a.join(", "));
            if (dnsInfo.aaaa.length)
                r.info(DNS, "AAAA records", dnsInfo.aaaa.join(", "));
            if (dnsInfo.cname.length) {
                facts.cname = dnsInfo.cname.join(", ");
                r.info(DNS, "CNAME", facts.cname);
                const TAKEOVER_SUFFIXES = [".github.io", ".herokuapp.com", ".azurewebsites.net", ".readthedocs.io", ".gitlab.io", ".surge.sh", ".pantheonsite.io"];
                for (const cn of dnsInfo.cname) {
                    const cnHost = cn.replace(/\.$/, "").toLowerCase();
                    if (!TAKEOVER_SUFFIXES.some((suf) => cnHost.endsWith(suf)))
                        continue;
                    let resolves = false;
                    try {
                        const t = await netx.resolveAll(cnHost);
                        resolves = t.a.length > 0 || t.aaaa.length > 0;
                    }
                    catch {
                        resolves = false;
                    }
                    if (!resolves) {
                        r.fail(DNS, `Possible subdomain takeover: ${target.host}`, `CNAME ${cnHost} does not resolve — the claimed service may be unclaimed (dangling CNAME)`);
                    }
                    break;
                }
            }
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
    }
    const ips = [...dnsInfo.a, ...dnsInfo.aaaa];
    if (!ips.length && !target.isIp)
        ips.push(...(await netx.lookupAll(target.host)));
    facts.ips = ips;
    if (!ips.length) {
        r.fail(DNS, "Host does not resolve", "check target spelling / network");
        r.info("Result", "Scan stopped", "no IP address to test");
        r.summary = [`${target.host} does not resolve — check the spelling or your connection.`];
        return 1;
    }
    const ip = ips[0];
    // ---- 2. WHOIS + geo ----
    if (opts.whois === false) {
        r.info("WHOIS", "WHOIS + IP info skipped", "disabled in tools/settings");
    }
    else {
        step("WHOIS + IP info");
        const whois = await netx.whoisLookup(target.host);
        if (whois.length)
            for (const line of whois)
                r.info("WHOIS", line, "");
        else
            r.info("WHOIS", "WHOIS unavailable", "no data returned (timeout / rate-limit / unknown TLD)");
        facts.geoSentence = await geoLookup(r, ip);
    }
    // ---- 2b. Imported report -> strike plan ----
    const attackPlan = opts.importedFindings && opts.importedFindings.length ? (0, importer_1.planAttack)(opts.importedFindings) : null;
    if (attackPlan) {
        step("imported report: strike plan");
        const imp = opts.importedFindings ?? [];
        if (imp.length) {
            r.info("Attack import", `${imp.length} findings imported`, `${attackPlan.failCount} fail · ${attackPlan.warnCount} warn — targeted first`);
        }
        else {
            r.info("Attack plan", "No imported report", "advanced methods run against the target as-is");
        }
        attackPlan.steps.slice(0, 6).forEach((s2, i) => r.info("Attack plan", `Step ${i + 1}`, s2));
        r.info("Attack plan", "Recon skipped", "no DNS/WHOIS/TLS-audit/exposure phases \u2014 effort scales attack payloads + RE only");
        if (attackPlan.ports.length)
            r.info("Attack plan", "Priority ports from report", attackPlan.ports.join(", "));
    }
    // ---- 3. Ports ----
    step(`port scan (${ip})`);
    // Continuous effort: extra ports scale in smoothly between effort 1 and 2.
    const extraCount = Math.round(Math.min(1, Math.max(0, opts.effort - 1)) * netx.EXTRA_PORTS.length);
    const portList = opts.ports && opts.ports.length
        ? [...new Set(opts.ports)]
        : [...new Set([...(attackPlan?.ports ?? []), ...netx.TOP_PORTS, ...netx.EXTRA_PORTS.slice(0, extraCount)])];
    facts.checkedPorts = portList.length;
    const open = await netx.scanPorts(ip, portList, opts.timeoutMs, 64);
    facts.openPorts = open;
    const openPorts = new Set(open.map((o) => o.port));
    if (!open.length) {
        r.info("Ports", "No scanned ports open", `${portList.length} ports checked on ${ip}`);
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
    // ---- 3b. Packet-level UDP scan (connected-UDP; works without root) ----
    if (opts.udp !== false && opts.effort >= 1.5) {
        step(`UDP packet scan (${ip})`);
        const udpRes = await packets.udpScan(ip);
        let udpOpen = 0;
        for (const u of udpRes) {
            if (u.state === "open") {
                udpOpen++;
                r.add(u.port === 161 ? "WARN" : "INFO", "UDP ports", `UDP ${u.port} open (${u.service})`, u.detail);
            }
        }
        r.info("UDP ports", "UDP scan summary", `${udpOpen} open, ${udpRes.length - udpOpen} filtered of 12 probed (closed ports omitted)`);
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
        const out = await httpx.httpAudit(r, scheme, target.host, port, opts.deepHttp === false ? 1 : opts.effort >= 1.5 ? 2 : 1);
        if (scheme === "https" && opts.tls !== false)
            await httpx.tlsAudit(r, target.host, port);
        else if (scheme === "https")
            r.info("TLS", "TLS audit skipped", "disabled in tools/settings");
        if (out) {
            baseUrl = out.finalUrl.replace(/\/+$/, "");
            facts.httpFinalUrl = out.finalUrl;
            facts.httpStatus = out.status;
        }
        // Smart operator decides follow-ups from live findings before they run.
        const op = await (0, operator_1.runOperator)(r, step, {
            effort: opts.effort,
            isIp: !!target.isIp,
            baseUrl: out ? baseUrl : null,
            openPorts: facts.openPorts,
            smartProbesEnabled: opts.smartProbes !== false,
        });
        facts.discoveredLogin = op.discoveredLogin;
        if (op.discoveredLogin)
            facts.loginFormUrl = op.discoveredLogin.url;
        facts.operatorActions = op.actions;
        if (out && (opts.exposureProbes !== false || opts.smartProbes !== false)) {
            step("exposure + smart follow-up probes");
            if (opts.effort >= 1.4 && opts.exposureProbes !== false)
                await httpx.exposureProbes(r, baseUrl);
            if (opts.smartProbes !== false && (opts.effort >= 1.6 || op.forceSmart))
                await httpx.smartProbes(r, baseUrl);
        }
    }
    else {
        r.info("HTTP", "No HTTP/HTTPS service found", `neither 80 nor 443 open on ${ip}`);
        const op = await (0, operator_1.runOperator)(r, step, {
            effort: opts.effort,
            isIp: !!target.isIp,
            baseUrl: null,
            openPorts: facts.openPorts,
            smartProbesEnabled: opts.smartProbes !== false,
        });
        facts.operatorActions = op.actions;
    }
    // ---- 4b. Offensive security modules (secrets, web exploit, API tests, cloud) ----
    if (baseUrl) {
        const modCtx = { baseUrl, target: target.display, authorised: opts.authorised, effort: opts.effort };
        const fetcher = async (url) => {
            const res = await netx.proxyFetch(url, { redirect: "manual" });
            const headers = {};
            res.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
            return { status: res.status, headers, body: (await res.text().catch(() => "")).slice(0, 300_000) };
        };
        if (opts.secretHunter !== false) {
            step("SecretHunter: client-side secret discovery");
            try {
                const rep = await secretshunter.huntUrl(baseUrl, fetcher);
                if (rep.hits.length) {
                    for (const line of secretshunter.describeHits(rep.hits).slice(0, 20))
                        r.fail("SecretHunter", line);
                    r.fail("SecretHunter", `${rep.hits.length} secret(s) found in client-side surfaces`, `values redacted — ${rep.scanned.length} source(s) scanned`);
                }
                else {
                    r.pass("SecretHunter", "No hardcoded secrets found in client-side surfaces", `${rep.scanned.length} source(s) scanned`);
                }
            }
            catch (e) {
                r.info("SecretHunter", "Secret scan failed", String(e));
            }
        }
        if (opts.webexploit !== false && opts.effort >= 1) {
            step("web exploitation engine");
            try {
                await webexploit.runWebExploit(modCtx, { onResult: (res) => r.add(res.sev, res.category, res.title, res.detail) });
            }
            catch (e) {
                r.info("Web exploitation", "Suite failed", String(e));
            }
        }
        if (opts.apitest !== false && opts.effort >= 1.2) {
            step("API attack testing");
            try {
                await apitest.runApiTests(modCtx, { onResult: (res) => r.add(res.sev, res.category, res.title, res.detail) });
            }
            catch (e) {
                r.info("API testing", "Suite failed", String(e));
            }
        }
        if (opts.cloudSec !== false && opts.effort >= 1.2) {
            step("cloud & infrastructure checks");
            try {
                await cloudsec.runCloudSec(modCtx, { onResult: (res) => r.add(res.sev, res.category, res.title, res.detail) });
            }
            catch (e) {
                r.info("Cloud & infrastructure", "Suite failed", String(e));
            }
        }
        if (opts.attacks !== false && opts.effort >= 1.5) {
            step("advanced attacks (JWT \u00b7 takeover \u00b7 WAF evasion \u00b7 default creds)");
            try {
                await attacks.runAttacks({ baseUrl, target: target.display, host: target.host, cname: facts.cname ?? undefined, authorised: opts.authorised, effort: opts.effort }, { onResult: (res) => r.add(res.sev, res.category, res.title, res.detail) });
            }
            catch (e) {
                r.info("Advanced attacks", "Suite failed", String(e));
            }
        }
        const webCtx = { baseUrl, target: target.display, authorised: opts.authorised, effort: opts.effort };
        if (opts.techFingerprint !== false && opts.effort >= 1) {
            step("technology fingerprint");
            try {
                await techfingerprint.runTechFingerprint(webCtx, { onResult: (res) => r.add(res.sev, res.category, res.title, res.detail) });
            }
            catch (e) {
                r.info("Technology fingerprint", "Suite failed", String(e));
            }
        }
        if (opts.headerQuality !== false && opts.effort >= 1) {
            step("header strength audit");
            try {
                await headerquality.runHeaderQuality(webCtx, { onResult: (res) => r.add(res.sev, res.category, res.title, res.detail) });
            }
            catch (e) {
                r.info("Header strength", "Suite failed", String(e));
            }
        }
        if (opts.mixedContent !== false && opts.effort >= 1) {
            step("mixed content & error verbosity");
            try {
                await mixedcontent.runMixedContent(webCtx, { onResult: (res) => r.add(res.sev, res.category, res.title, res.detail) });
                await errorhandling.runErrorHandling(webCtx, { onResult: (res) => r.add(res.sev, res.category, res.title, res.detail) });
            }
            catch (e) {
                r.info("Mixed content / errors", "Suite failed", String(e));
            }
        }
        if (opts.openRedirect !== false && opts.effort >= 1.2) {
            step("open redirect & host injection");
            try {
                await openredirect.runOpenRedirect(webCtx, { onResult: (res) => r.add(res.sev, res.category, res.title, res.detail) });
                await hostinjection.runHostInjection(webCtx, { onResult: (res) => r.add(res.sev, res.category, res.title, res.detail) });
            }
            catch (e) {
                r.info("Redirect / host injection", "Suite failed", String(e));
            }
        }
        if (opts.effort >= 1) {
            if (opts.dirListing !== false) {
                step("directory listing & well-known");
                try {
                    await dirlisting.runDirListing(webCtx, { onResult: (res) => r.add(res.sev, res.category, res.title, res.detail) });
                    await wellknown.runWellKnown(webCtx, { onResult: (res) => r.add(res.sev, res.category, res.title, res.detail) });
                }
                catch (e) {
                    r.info("Directory listing / well-known", "Suite failed", String(e));
                }
            }
        }
    }
    {
        const netCtx = { baseUrl: baseUrl || `http://${target.host}`, target: target.display, host: target.host, domain: target.host, servername: target.host, authorised: opts.authorised, effort: opts.effort };
        if (opts.emailSec !== false && opts.effort >= 1) {
            step("email security (SPF/DMARC/DKIM)");
            try {
                await emailsec.runEmailSec(netCtx, { onResult: (res) => r.add(res.sev, res.category, res.title, res.detail) });
            }
            catch (e) {
                r.info("Email security", "Suite failed", String(e));
            }
        }
        if (opts.dnsSecurity !== false && opts.effort >= 1) {
            step("DNS security (AXFR/resolver)");
            try {
                await dnssecurity.runDnsSecurity(netCtx, { onResult: (res) => r.add(res.sev, res.category, res.title, res.detail) });
            }
            catch (e) {
                r.info("DNS security", "Suite failed", String(e));
            }
        }
        if (opts.serviceExposure !== false && opts.effort >= 1.2) {
            step("service exposure probes");
            try {
                await serviceexposure.runServiceExposure(netCtx, { onResult: (res) => r.add(res.sev, res.category, res.title, res.detail) });
            }
            catch (e) {
                r.info("Service exposure", "Suite failed", String(e));
            }
        }
        if (opts.certIntel !== false && opts.effort >= 1) {
            step("certificate intelligence");
            try {
                await certintel.runCertIntel(netCtx, { onResult: (res) => r.add(res.sev, res.category, res.title, res.detail) });
            }
            catch (e) {
                r.info("Certificate intelligence", "Suite failed", String(e));
            }
        }
        if (opts.tlsDeep !== false && opts.effort >= 1.5) {
            step("TLS protocol matrix");
            try {
                await tlsdeep.runTlsDeep(netCtx, { onResult: (res) => r.add(res.sev, res.category, res.title, res.detail) });
            }
            catch (e) {
                r.info("TLS protocol matrix", "Suite failed", String(e));
            }
        }
    }
    // ---- 5. Brute-force phases (MAX effort, authorised only) ----
    if (opts.effort > 2) {
        step(`brute-force phases (effort ${opts.effort})`);
        if (!opts.authorised) {
            r.warn("Brute force", "Skipped — authorisation required", "re-run with --authorised (lab/CTF or written permission only)");
        }
        else {
            // Continuous brute intensity: fraction of wordlists scales 2.0 -> 3.0.
            const bruteFrac = Math.min(1, Math.max(0, opts.effort - 2));
            if (opts.subdomains === false) {
                r.info("Brute force", "Subdomain brute skipped", "disabled in settings/config");
            }
            else if (!target.isIp) {
                const subWords = wordlists_1.SUBDOMAINS.slice(0, Math.max(10, Math.round(bruteFrac * wordlists_1.SUBDOMAINS.length)));
                step(`subdomain brute force (${subWords.length} of ${wordlists_1.SUBDOMAINS.length} words)`);
                const subs = await brute.bruteSubdomains(target.host, subWords, 40);
                facts.subsFound = subs.found.map((s) => s.host);
                facts.subsTried = subs.tried;
                facts.wildcard = subs.wildcard;
                if (subs.wildcard) {
                    r.warn("Brute force", "Wildcard DNS detected", "all subdomains may resolve — results unreliable");
                }
                for (const s of subs.found)
                    r.info("Brute force", `Subdomain ${s.host}`, s.ips.join(", "));
                r.info("Brute force", "Subdomain brute done", `${subs.found.length} found of ${subs.tried} tried`);
                if (subs.found.length && !subs.wildcard) {
                    step(`follow-up: probing ${Math.min(subs.found.length, 20)} discovered subdomains`);
                    const follow = await brute.followUpSubdomains(subs.found.map((x) => x.host));
                    facts.subFollowChecked = follow.length;
                    for (const fup of follow) {
                        r.info("Brute force", `Subdomain web check ${fup.host}`, `${fup.url} -> ${fup.status}${fup.title ? ` · ${fup.title}` : ""}${fup.server ? ` · server: ${fup.server}` : ""}`);
                    }
                    r.info("Brute force", "Subdomain follow-up done", `${follow.length} responded`);
                }
            }
            else {
                r.info("Brute force", "Subdomain brute skipped", "target is an IP literal");
            }
            if (opts.paths === false) {
                r.info("Brute force", "Path brute skipped", "disabled in settings/config");
            }
            else if (baseUrl) {
                const pathList = wordlists_1.PATHS_BIG.slice(0, Math.max(10, Math.round(bruteFrac * wordlists_1.PATHS_BIG.length)));
                step(`path brute force (${pathList.length} of ${wordlists_1.PATHS_BIG.length} paths)`);
                const paths = await brute.brutePaths(baseUrl, pathList, 15);
                facts.pathInteresting = paths.hits.length;
                facts.pathTried = paths.tried;
                step("verifying interesting paths (content check)");
                const verified = await brute.verifyPaths(baseUrl, paths.hits);
                for (const h of verified) {
                    const sensitive = brute.SENSITIVE_PATH_HINTS.some((s) => h.path.toLowerCase().includes(s)) || !!h.note;
                    const title = `Path ${h.path} -> ${h.status}`;
                    if (sensitive && h.status === 200)
                        r.fail("Brute force", title, h.note || "sensitive path exposed");
                    else if (h.status === 200)
                        r.info("Brute force", title, [h.len >= 0 ? `${h.len} bytes` : "", h.note].filter(Boolean).join(" · "));
                    else
                        r.info("Brute force", title, "");
                }
                r.info("Brute force", "Path brute done", `${paths.hits.length} interesting of ${paths.tried} tried (${paths.suppressed} soft-404 suppressed)`);
                if (opts.reverse !== false) {
                    const artifacts = verified.filter((h) => h.status === 200 && /\.(apk|dex|jar|ipa)(\?.*)?$/i.test(h.path));
                    if (artifacts.length) {
                        step(`reverse engineering: analysing ${Math.min(artifacts.length, 2)} artifact(s)`);
                        for (const art of artifacts.slice(0, 2)) {
                            try {
                                const a = await (0, reverse_1.analyzeUrlSample)(baseUrl.replace(/\/+$/, "") + art.path, art.path.split("/").pop() ?? art.path);
                                reportReAnalysis(r, a);
                            }
                            catch (e) {
                                r.warn("Reverse engineering", `Analysis failed: ${art.path}`, String(e?.message ?? e).slice(0, 120));
                            }
                        }
                    }
                    else {
                        r.info("Reverse engineering", "No downloadable artifacts among path hits", "RE triage skipped — it engages decisively only when a sample exists");
                    }
                }
            }
            if (opts.activeProbes) {
                if (baseUrl) {
                    step("active attack probes (authorised Max)");
                    await httpx.activeWebProbes(r, baseUrl);
                }
                const openSet = new Set(facts.openPorts.map((o) => o.port));
                if (openSet.has(21)) {
                    step("active probe: FTP anonymous login");
                    const ftp = await brute.checkFtpAnonymous(ip, 21);
                    if (ftp.found)
                        r.fail("Active probes", "FTP anonymous login accepted", ftp.detail);
                    else
                        r.info("Active probes", "FTP anonymous login refused", ftp.detail);
                }
                if (openSet.has(6379)) {
                    step("active probe: Redis unauthenticated check");
                    const rd = await brute.checkRedisNoAuth(ip, 6379);
                    if (rd.found)
                        r.fail("Active probes", "Redis accepts commands without auth", rd.detail);
                    else
                        r.info("Active probes", "Redis auth check", rd.detail);
                }
                if (openSet.has(9200)) {
                    step("active probe: Elasticsearch unauthenticated check");
                    const es = await brute.checkElasticNoAuth(ip, 9200);
                    if (es.found)
                        r.fail("Active probes", "Elasticsearch HTTP API open without auth", es.detail);
                    else
                        r.info("Active probes", "Elasticsearch auth check", es.detail);
                }
                if (openSet.has(25)) {
                    step("active probe: SMTP open-relay check");
                    const sm = await brute.checkSmtpOpenRelay(ip, 25);
                    if (sm.found)
                        r.warn("Active probes", "SMTP may be an open relay", sm.detail);
                    else
                        r.info("Active probes", "SMTP relay check", sm.detail);
                }
                if (openSet.has(11211)) {
                    step("active probe: Memcached unauthenticated check");
                    const mc = await brute.checkMemcached(ip, 11211);
                    if (mc.found)
                        r.fail("Active probes", "Memcached stats readable without auth", mc.detail);
                    else
                        r.info("Active probes", "Memcached auth check", mc.detail);
                }
                if (openSet.has(2375)) {
                    step("active probe: Docker API unauthenticated check");
                    const dk = await brute.checkDockerApi(ip, 2375);
                    if (dk.found)
                        r.fail("Active probes", "Docker remote API open without auth", dk.detail);
                    else
                        r.info("Active probes", "Docker API auth check", dk.detail);
                }
                step("active probe: SNMP public community");
                const sn = await packets.snmpProbe(ip);
                if (sn.found)
                    r.warn("Active probes", "SNMP answers community 'public'", sn.detail);
                else
                    r.info("Active probes", "SNMP public-community check", sn.detail);
                if (caps.packetLevel && caps.tools.nmap) {
                    step("external SYN scan (nmap)");
                    const syn = await packets.runExternalSynScan(ip);
                    if (syn)
                        r.info("Active probes", "External SYN scan (nmap)", syn.length ? `open: ${syn.join(", ")}` : "no open ports among top 100");
                    else
                        r.info("Active probes", "External SYN scan unavailable", "nmap needs root/privileges here — connect-scan results already collected");
                }
                if (!target.isIp) {
                    step("active probe: DNS zone transfer (AXFR)");
                    const ax = await brute.checkZoneTransfer(target.host);
                    if (ax.found)
                        r.fail("Active probes", "DNS zone transfer permitted", ax.detail);
                    else
                        r.info("Active probes", "DNS zone-transfer check", ax.detail);
                }
            }
            if (opts.bruteLogin) {
                step("login brute force: discovering login form");
                let loginUrl = opts.loginUrl ?? null;
                let userField = opts.userField;
                let passField = opts.passField;
                if (facts.discoveredLogin) {
                    loginUrl = facts.discoveredLogin.url;
                    userField = facts.discoveredLogin.userField;
                    passField = facts.discoveredLogin.passField;
                    facts.loginFormUrl = loginUrl;
                    r.info("Brute force", "Login form found (operator-mapped)", `${loginUrl} (fields ${userField} / ${passField})`);
                }
                else if (baseUrl) {
                    const discovered = await brute.discoverLoginForm(baseUrl, loginUrl, wordlists_1.LOGIN_PATHS);
                    if (discovered) {
                        loginUrl = discovered.url;
                        userField = discovered.userField;
                        passField = discovered.passField;
                        facts.loginFormUrl = discovered.url;
                        r.info("Brute force", "Login form found", `${discovered.url} (fields ${userField} / ${passField})`);
                    }
                }
                if (!loginUrl)
                    loginUrl = baseUrl ? `${baseUrl}/login` : null;
                if (!loginUrl) {
                    r.warn("Brute force", "Login brute skipped", "no login form found and no HTTP base URL — pass --login-url");
                }
                else {
                    step("login brute force (bounded, throttled)");
                    let pairs = wordlists_1.CREDS_DEFAULT;
                    if (opts.credsText) {
                        const parsed = parseCredsText(opts.credsText);
                        if (parsed.length)
                            pairs = parsed;
                    }
                    const res = await brute.bruteLogin(loginUrl, pairs, {
                        maxAttempts: Math.min(opts.labLoginMax ?? 250, Math.round(40 + bruteFrac * 210)), delayMs: 250, userField, passField,
                    });
                    facts.loginTried = res.tried;
                    if (res.found) {
                        facts.loginFound = `${res.found.user}:${res.found.pass}`;
                        r.fail("Brute force", "Weak/default credentials work", `${res.found.user}:${res.found.pass} at ${loginUrl} (tried ${res.tried})`);
                    }
                    else {
                        r.info("Brute force", "No default credentials worked", `tried ${res.tried} at ${loginUrl}`);
                    }
                }
            }
        }
    }
    if (opts.reverse !== false && attackPlan && attackPlan.artifactUrls.length) {
        step(`reverse engineering: analysing ${Math.min(attackPlan.artifactUrls.length, 2)} imported artifact(s)`);
        for (const u of attackPlan.artifactUrls.slice(0, 2)) {
            try {
                const a = await (0, reverse_1.analyzeUrlSample)(u, u.split("/").pop()?.split("?")[0] || "artifact");
                reportReAnalysis(r, a);
            }
            catch (e) {
                r.warn("Reverse engineering", `Analysis failed: ${u}`, String(e?.message ?? e).slice(0, 120));
            }
        }
    }
    let aiExtraCreds = [];
    // ---- AI multi-planned attacking: last stage, exploits everything above ----
    if (opts.aiAttack === false) {
        r.info("AI multi-attack", "AI multi-planned attacking skipped", "disabled in tools/settings");
    }
    else if (opts.effort > 2) {
        if (!opts.authorised) {
            r.info("AI multi-attack", "AI multi-planned attacking skipped", "authorised confirmation required (Max effort)");
        }
        else {
            step("AI multi-planned attacking (reading all findings, building the strike plan)");
            const aiFrac = Math.min(1, Math.max(0, opts.effort - 2));
            const aiFindings = r.findings.map((f) => ({ sev: f.sev, section: f.section, title: f.title, detail: f.detail }));
            if (opts.importedFindings) {
                for (const f of opts.importedFindings) {
                    const sevText = String(f.severity).toUpperCase();
                    const sev = sevText === "FAIL" || sevText === "WARN" || sevText === "PASS" ? sevText : "INFO";
                    aiFindings.push({ sev, section: f.section || "Imported report", title: f.title, detail: f.detail });
                }
            }
            let aiCreds = wordlists_1.CREDS_DEFAULT;
            if (opts.credsText) {
                const parsed = parseCredsText(opts.credsText);
                if (parsed.length)
                    aiCreds = parsed;
            }
            let aiTlsPort = null;
            if (baseUrl && baseUrl.startsWith("https")) {
                try {
                    const u = new URL(baseUrl);
                    aiTlsPort = u.port ? parseInt(u.port, 10) : 443;
                }
                catch {
                    aiTlsPort = 443;
                }
            }
            const aiCtx = {
                host: target.host, ip, isIp: !!target.isIp,
                openPorts: facts.openPorts.map((o) => o.port),
                baseUrl, tlsPort: aiTlsPort,
                loginForm: facts.discoveredLogin
                    ? { url: facts.discoveredLogin.url, userField: facts.discoveredLogin.userField, passField: facts.discoveredLogin.passField }
                    : null,
                creds: aiCreds,
                maxLoginAttempts: Math.min(opts.labLoginMax ?? 250, Math.round(40 + aiFrac * 210)),
                subs: facts.subsFound ?? [],
                extraCreds: [],
            };
            await aiattack.runAiAttack(r, aiFindings, aiCtx, { maxSteps: Math.round(4 + aiFrac * 12), step });
            aiExtraCreds = aiCtx.extraCreds;
        }
    }
    // ---- LLM researcher coordination: rotating endpoint pool, silent failover ----
    if (opts.llmResearch) {
        const effLlmMode = researcher.resolveLlmMode(opts.llmMode, {
            failCount: r.findings.filter((f) => f.sev === "FAIL").length,
        });
        step(`LLM researcher (${researcher.llmModeLabel(effLlmMode)}): building redacted brief for the endpoint pool`);
        let pool = researcher.normalizePool(opts.llmEndpoints);
        if (!pool.length && (opts.llmEndpoint || "").trim()) {
            pool = researcher.normalizePool([{ label: "Custom endpoint", url: opts.llmEndpoint, enabled: true }]);
        }
        if (!pool.length) {
            pool = [{ id: "default", label: "Pollinations Classic", url: researcher.DEFAULT_ENDPOINT, enabled: true }];
        }
        const aiSummaryLine = r.findings
            .filter((f) => f.section === "AI multi-attack" && f.title.includes("summary"))
            .map((f) => f.detail)[0] || "";
        const prompt = researcher.buildPrompt({
            targetDisplay: target.display, mode: "auto", effort: opts.effort,
            findings: r.findings, aiSummary: aiSummaryLine, llmMode: effLlmMode,
        });
        const reply = await researcher.askPool(pool, prompt, {
            timeoutMs: 60_000, perAttemptMs: 22_000, maxAttempts: Math.min(4, pool.length),
            startIndex: opts.llmNextIndex || 0,
            onAttempt: (m) => step(m),
        });
        if (reply.ok && reply.text.trim() && reply.used) {
            const used = reply.used;
            r.researcherText = reply.text;
            r.researcherEndpoint = `${used.label} — ${used.url}`;
            r.researcherMs = reply.ms;
            r.researcherMode = effLlmMode;
            const lines = reply.text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean).slice(0, 14);
            r.info("LLM researcher", `Researcher analysis received \u2014 ${researcher.llmModeLabel(effLlmMode)} (${(reply.ms / 1000).toFixed(1)}s via ${used.label})`, (lines[0] || "full text in Smart AI analysis").slice(0, 240));
            lines.slice(1).forEach((l, i) => r.info("LLM researcher", `Researcher note ${i + 1}`, l.slice(0, 300)));
            // Lead / Auto-all: LabScope executes the LLM-planned chain with its own
            // verified strike primitives (built-in planner maps each step; the LLM
            // never runs free-form commands). Authorised runs only.
            if (effLlmMode === "lead") {
                const chainSteps = researcher.parseChainPlan(reply.text).slice(0, 6);
                if (chainSteps.length) {
                    r.info("LLM attack chain", `Chain plan received (${chainSteps.length} step(s))`, chainSteps.join(" \u2192 ").slice(0, 600));
                    if (opts.authorised) {
                        step("LLM attack chain: executing researcher-planned strikes with verified LabScope primitives");
                        const toksFor = (st) => {
                            const toks = [];
                            if (/env|secret|disclos|backup|\.git|wp-config|phpinfo|actuator/i.test(st))
                                toks.push("exposed disclosure .env backup");
                            if (/login|credential|password|sign[- ]?in|\bauth\b/i.test(st))
                                toks.push("login credential default password");
                            if (/sql|xss|traversal|lfi|ssrf|injection|upload|redirect/i.test(st))
                                toks.push("sql injection xss traversal file inclusion");
                            const svc = st.match(/redis|elasticsearch|ftp|smtp|memcached|docker|snmp|axfr|zone transfer/gi);
                            if (svc)
                                toks.push(svc.join(" "));
                            if (/tls|ssl|certificate/i.test(st))
                                toks.push("tls ssl certificate");
                            if (/takeover|dangling/i.test(st))
                                toks.push("subdomain takeover dangling");
                            return toks.length ? ` [${toks.join(" ")}]` : "";
                        };
                        const synth = chainSteps.map((st, i) => ({
                            sev: "WARN", section: "LLM attack chain",
                            title: `LLM step ${i + 1}: ${st.slice(0, 90)}`,
                            detail: `${st}${toksFor(st)}`,
                        }));
                        let chainCreds = wordlists_1.CREDS_DEFAULT;
                        if (opts.credsText) {
                            const parsed = parseCredsText(opts.credsText);
                            if (parsed.length)
                                chainCreds = parsed;
                        }
                        let chainTlsPort = null;
                        if (baseUrl && baseUrl.startsWith("https")) {
                            try {
                                const u = new URL(baseUrl);
                                chainTlsPort = u.port ? parseInt(u.port, 10) : 443;
                            }
                            catch {
                                chainTlsPort = 443;
                            }
                        }
                        await aiattack.runAiAttack(r, synth, {
                            host: target.host, ip, isIp: !!target.isIp,
                            openPorts: facts.openPorts.map((o) => o.port),
                            baseUrl, tlsPort: chainTlsPort,
                            loginForm: facts.discoveredLogin
                                ? { url: facts.discoveredLogin.url, userField: facts.discoveredLogin.userField, passField: facts.discoveredLogin.passField }
                                : null,
                            creds: chainCreds,
                            maxLoginAttempts: opts.labLoginMax ?? 250,
                            subs: facts.subsFound ?? [],
                            extraCreds: [],
                        }, { maxSteps: 6, step, section: "LLM attack chain" });
                    }
                    else {
                        r.info("LLM attack chain", "Chain execution skipped \u2014 confirmation required", "re-run authorised (Max effort) to execute the LLM-planned strikes with verified primitives; the plan is in the researcher notes above");
                    }
                }
                else {
                    r.info("LLM attack chain", "No machine-readable CHAIN-PLAN block parsed", "the researcher's reply is kept as analysis only \u2014 in lead mode ask for a CHAIN-PLAN block to drive execution");
                }
            }
            // Advance the saved rotation cursor so the next run starts on the following endpoint.
            try {
                const cfgNow = (0, config_1.loadConfig)();
                const cfgPool = researcher.normalizePool(cfgNow.llmEndpoints);
                const pos = cfgPool.findIndex((e) => e.id === used.id || e.url === used.url);
                if (pos >= 0 && cfgPool.length) {
                    cfgNow.llmEndpoints = cfgPool;
                    cfgNow.llmNextIndex = (pos + 1) % cfgPool.length;
                    (0, config_1.saveConfig)(cfgNow);
                }
            }
            catch { /* rotation persistence is best-effort */ }
        }
        else {
            r.warn("LLM researcher", "All researcher endpoints failed", `${(reply.error || "no reply").slice(0, 300)} — built-in Smart AI analysis used instead`);
        }
    }
    // ---- Full hacker mode: replay every credential/result found, strike everything (time-boxed) ----
    let hackerCracked = false;
    let hackerDetail = "";
    if (opts.hackerMode) {
        if (!opts.authorised) {
            r.info("Full hacker mode", "Full hacker mode skipped \u2014 confirmation required", "tried-everything reuse + strikes need an authorised run (Max effort with confirmation, or CLI --authorised --hacker)");
        }
        else {
            step("Full hacker mode: gathering every credential and result found so far");
            const vault = [];
            const pushPair = (u, pw) => {
                if (u && pw && !vault.some((e) => e.user === u && e.pass === pw))
                    vault.push({ user: u, pass: pw });
            };
            if (facts.loginFound) {
                const ci = facts.loginFound.indexOf(":");
                if (ci > 0)
                    pushPair(facts.loginFound.slice(0, ci), facts.loginFound.slice(ci + 1));
            }
            for (const c of aiExtraCreds)
                pushPair(c.user, c.pass);
            for (const f of r.findings) {
                const m = f.detail.match(/credentials accepted:\s*(\S+?):(\S+)\s+at\s+/i);
                if (m)
                    pushPair(m[1], m[2]);
            }
            let hackerCreds = wordlists_1.CREDS_DEFAULT;
            if (opts.credsText) {
                const parsed = parseCredsText(opts.credsText);
                if (parsed.length)
                    hackerCreds = parsed;
            }
            const hFrac = Math.min(1, Math.max(0, opts.effort - 2));
            const hout = await hacker.runHackerMode(r, {
                host: target.host, ip: ip || "", isIp: !!target.isIp,
                openPorts: facts.openPorts.map((o) => o.port),
                baseUrl,
                loginForm: facts.discoveredLogin
                    ? { url: facts.discoveredLogin.url, userField: facts.discoveredLogin.userField, passField: facts.discoveredLogin.passField }
                    : null,
                vault, defaultCreds: hackerCreds,
                maxLoginAttempts: Math.min(opts.labLoginMax ?? 250, Math.round(40 + hFrac * 210)),
                subs: facts.subsFound ?? [],
            }, { step });
            hackerCracked = hout.cracked;
            hackerDetail = hout.crackedDetail;
            r.hackerCracked = hout.cracked;
            r.hackerDetail = hout.crackedDetail;
        }
    }
    r.info("Timing", "Total scan time", `${((Date.now() - scanStartedAt) / 1000).toFixed(1)} seconds (effort ${opts.effort})`);
    // ---- 8b. Payload laboratory + AI offensive analyst ----
    if (opts.payloadLab !== false && opts.effort > 1) {
        step("payload laboratory: building lab package");
        try {
            const pkg = payloadlab.buildLabPackage();
            r.info("Payload laboratory", "Lab test package generated", `${pkg.files.length} files (${pkg.index.payloads} payloads x encodings/WAF variants, ${pkg.index.sims} inert malware sims) in ${pkg.dir}`);
        }
        catch (e) {
            r.info("Payload laboratory", "Package generation failed", String(e));
        }
    }
    const analyst = aianalyst.analyse(r.findings);
    for (const c of analyst.chains) {
        r.info("Offensive analyst", c.name, `${c.confidence} confidence — ${c.impact}`);
    }
    if (analyst.nextActions.length) {
        r.info("Offensive analyst", "Smart next actions", analyst.nextActions.slice(0, 3).join(" \u00b7 "));
    }
    r.analyst = analyst;
    r.summary = buildSummary(r, target, facts).concat(analyst.lines);
    // Scan memory: persist this operation (counts + cracked flag, never
    // passwords) so LabScope remembers the target and enforces cooldown.
    try {
        hist.appendHistory({
            ts: Date.now(), date: new Date().toISOString(),
            target: target.display, targetKey: hist.targetKey(target.display),
            mode: "auto", effort: opts.effort, authorised: !!opts.authorised,
            durationSec: Math.round(((Date.now() - scanStartedAt) / 1000) * 10) / 10,
            counts: r.counts(),
            topFails: r.findings.filter((f) => f.sev === "FAIL").slice(0, 5).map((f) => f.title),
            cracked: hackerCracked, crackedDetail: hackerDetail,
            llmMode: r.researcherMode || "", hackerMode: !!opts.hackerMode,
        });
    }
    catch { /* scan memory is best-effort */ }
    return 0;
}
