"use strict";
// ---------------------------------------------------------------------------
// Multi-target scope parsing — real engagements carry dozens of targets.
// Accepts mixed input (URLs, domains, IPs, host:port, CIDR ranges), one per
// line or comma-separated; strips comments, dedupes, expands CIDRs with caps.
// ---------------------------------------------------------------------------
Object.defineProperty(exports, "__esModule", { value: true });
exports.MIN_PREFIX = exports.MAX_PER_CIDR = exports.MAX_TARGETS = void 0;
exports.expandCidr = expandCidr;
exports.parseTargets = parseTargets;
exports.targetLabel = targetLabel;
exports.MAX_TARGETS = 64;
exports.MAX_PER_CIDR = 64;
/** Largest CIDR block we expand (/24 = 256 addresses). */
exports.MIN_PREFIX = 24;
const URL_RE = /^https?:\/\/[^\s/?#]+(?:\/\S*)?$/i;
const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const HOSTPORT_RE = /^([a-z0-9][a-z0-9-._]*[a-z0-9]|[a-z0-9]):(\d{1,5})$/i;
const HOST_RE = /^([a-z0-9][a-z0-9-]*\.)*[a-z0-9][a-z0-9-]*\.([a-z]{2,63}|local|lab|test|internal)$/i;
function isIpv4(s) {
    const m = IPV4_RE.exec(s);
    if (!m)
        return false;
    for (let i = 1; i <= 4; i++)
        if (parseInt(m[i], 10) > 255)
            return false;
    return true;
}
function ipv4ToInt(ip) {
    return ip.split(".").reduce((acc, o) => (acc << 8) + parseInt(o, 10), 0) >>> 0;
}
function intToIpv4(n) {
    return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
}
/** Expand an IPv4 CIDR to host strings. Null when invalid / too large. */
function expandCidr(cidr) {
    const [ip, prefixRaw] = cidr.split("/");
    const prefix = parseInt(prefixRaw ?? "", 10);
    if (!isIpv4(ip) || Number.isNaN(prefix) || prefix < exports.MIN_PREFIX || prefix > 32)
        return null;
    const size = 2 ** (32 - prefix);
    const base = ipv4ToInt(ip) & (0xffffffff << (32 - prefix)) >>> 0;
    const count = Math.min(size, exports.MAX_PER_CIDR);
    const hosts = [];
    // skip network + broadcast for roomy blocks
    const start = size > 2 ? 1 : 0;
    const end = size > 2 ? count + 1 : count;
    for (let i = start; i < Math.min(end, size - (size > 2 ? 1 : 0)); i++)
        hosts.push(intToIpv4((base + i) >>> 0));
    return { hosts, truncated: size > exports.MAX_PER_CIDR };
}
function tokenKind(tok) {
    if (URL_RE.test(tok))
        return "url";
    if (tok.includes("/"))
        return isIpv4(tok.split("/")[0]) ? "cidr" : "bad";
    if (isIpv4(tok))
        return "ip";
    if (tok.startsWith("[") || tok.includes(":"))
        return HOSTPORT_RE.test(tok) || tok.includes(":") ? "host" : "bad";
    return HOST_RE.test(tok) ? "host" : "bad";
}
/**
 * Parse free-form scope text into scan-ready targets.
 * Lines and commas separate; `#` starts a comment; blank lines ignored.
 */
function parseTargets(input, opts = {}) {
    const max = opts.max ?? exports.MAX_TARGETS;
    const rawText = Array.isArray(input) ? input.join("\n") : String(input ?? "");
    const tokens = rawText
        .split(/[\n,]+/)
        .map((t) => t.replace(/#.*$/, "").trim())
        .filter((t) => t.length > 0);
    const targets = [];
    const rejected = [];
    const notes = [];
    const seen = new Set();
    let overflow = 0;
    const push = (t) => {
        const key = t.toLowerCase();
        if (seen.has(key))
            return;
        if (targets.length >= max) {
            overflow++;
            return;
        }
        seen.add(key);
        targets.push(t);
    };
    for (const tok of tokens) {
        const kind = tokenKind(tok);
        if (kind === "url" || kind === "ip" || kind === "host") {
            push(tok);
        }
        else if (kind === "cidr") {
            const exp = expandCidr(tok);
            if (!exp) {
                rejected.push({ raw: tok, note: `CIDR too large or invalid (min /${exports.MIN_PREFIX}, max ${exports.MAX_PER_CIDR} hosts expanded)` });
                continue;
            }
            if (exp.truncated)
                notes.push(`${tok}: expanded to first ${exp.hosts.length} hosts (cap ${exports.MAX_PER_CIDR})`);
            exp.hosts.forEach(push);
        }
        else {
            rejected.push({ raw: tok, note: "not a URL, domain, IP or CIDR" });
        }
    }
    if (overflow)
        notes.push(`${overflow} more target(s) dropped — per-run cap is ${max}`);
    return { targets, rejected, notes };
}
/** Short label for progress lines. */
function targetLabel(t, index, total) {
    return total > 1 ? `[${index + 1}/${total}] ${t}` : t;
}
