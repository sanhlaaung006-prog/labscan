"use strict";
// ---------------------------------------------------------------------------
// Certificate intelligence (WSTG-INFO-05/CRYPTO) — peer certificate validity,
// key strength, signature algorithm, issuer and SAN-derived hostname recon.
// Uses a TLS handshake with verification disabled (assessment of the cert
// itself); the seam is injectable for tests.
// ---------------------------------------------------------------------------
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
exports.CERTINTEL_CHECKS = void 0;
exports.runCertIntel = runCertIntel;
const engine = __importStar(require("./engine"));
function hostOf(ctx) {
    return (ctx.host ?? ctx.target).replace(/^\[|\]$/g, "").split(":")[0] || ctx.target;
}
function defaultTls(host, port, servername, timeoutMs) {
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const tls = require("node:tls");
    return new Promise((resolve) => {
        let settled = false;
        const done = (v) => { if (!settled) {
            settled = true;
            try {
                sock.destroy();
            }
            catch { /* noop */ }
            resolve(v);
        } };
        const sock = tls.connect({ host, port, servername, rejectUnauthorized: false, timeout: timeoutMs }, () => {
            const c = sock.getPeerCertificate();
            if (!c || !c.subject) {
                done(null);
                return;
            }
            const extra = c;
            done({
                subject: String(c.subject.CN ?? ""),
                issuer: String(c.issuer?.CN ?? ""),
                validFrom: String(c.valid_from ?? ""),
                validTo: String(c.valid_to ?? ""),
                subjectaltname: String(c.subjectaltname ?? ""),
                bits: typeof c.bits === "number" ? c.bits : undefined,
                sigAlg: String(extra.sigalgs ?? extra.sigAlg ?? "") || undefined,
                fingerprint256: String(c.fingerprint256 ?? "") || undefined,
            });
        });
        sock.on("error", () => done(null));
        sock.on("timeout", () => done(null));
        setTimeout(() => done(null), timeoutMs + 500);
    });
}
const certValidity = {
    id: "cert.validity",
    category: "Certificate intelligence",
    title: "Certificate validity",
    async run(ctx) {
        const host = hostOf(ctx);
        const probe = ctx.tlsProbe ?? defaultTls;
        const cert = await probe(host, ctx.port ?? 443, ctx.servername ?? host, 5000);
        if (!cert)
            return [{ sev: "INFO", title: "Certificate validity", detail: "no TLS certificate obtained (plain-HTTP service or handshake refused)" }];
        const out = [];
        const from = Date.parse(cert.validFrom), to = Date.parse(cert.validTo);
        const now = Date.now();
        if (!Number.isNaN(to)) {
            if (to < now)
                out.push({ sev: "FAIL", title: "Certificate validity", detail: `certificate EXPIRED on ${cert.validTo} — browsers block the site, attackers MITM freely` });
            else if (to - now < 30 * 86400_000)
                out.push({ sev: "WARN", title: "Certificate validity", detail: `certificate expires ${cert.validTo} (under 30 days)` });
            else
                out.push({ sev: "PASS", title: "Certificate validity", detail: `valid ${cert.validFrom} → ${cert.validTo}` });
        }
        else {
            out.push({ sev: "WARN", title: "Certificate validity", detail: "certificate validity dates unreadable" });
        }
        void from;
        const weak = [];
        if (/^$/.test(cert.subject) && /^$/.test(cert.issuer))
            weak.push("self-issued");
        if (cert.subject && cert.issuer && cert.subject === cert.issuer)
            weak.push("self-signed");
        if (cert.bits && cert.bits < 2048)
            weak.push(`weak key (${cert.bits} bits)`);
        if (cert.sigAlg && /sha1|md5/i.test(cert.sigAlg))
            weak.push(`weak signature (${cert.sigAlg})`);
        if (weak.length)
            out.push({ sev: "WARN", title: "Certificate trust", detail: weak.join("; ") });
        else
            out.push({ sev: "PASS", title: "Certificate trust", detail: `issued by ${cert.issuer || "unknown CA"}${cert.bits ? `, ${cert.bits}-bit key` : ""}` });
        return out;
    },
};
const certSanRecon = {
    id: "cert.san-recon",
    category: "Certificate intelligence",
    title: "SAN hostname recon",
    async run(ctx) {
        const host = hostOf(ctx);
        const probe = ctx.tlsProbe ?? defaultTls;
        const cert = await probe(host, ctx.port ?? 443, ctx.servername ?? host, 5000);
        if (!cert || !cert.subjectaltname)
            return [{ sev: "INFO", title: "SAN hostname recon", detail: "no Subject Alternative Names to mine" }];
        const names = cert.subjectaltname.split(",").map((s) => s.trim().replace(/^DNS:/i, "").trim()).filter(Boolean);
        const hostnames = names.filter((n) => !/^\d+\.\d+\.\d+\.\d+$|:/.test(n));
        const wildcards = hostnames.filter((n) => n.startsWith("*."));
        const apex = host.replace(/^www\./, "");
        const related = hostnames.filter((n) => n !== host && (n.endsWith("." + apex) || n === apex));
        const out = [{
                sev: "INFO",
                title: "SAN hostname recon",
                detail: `${hostnames.length} name(s) in the certificate${related.length ? ` — related hosts to test: ${[...new Set(related)].slice(0, 6).join(", ")}` : ""}${wildcards.length ? ` (${wildcards.length} wildcard)` : ""}`,
            }];
        return out;
    },
};
exports.CERTINTEL_CHECKS = [certValidity, certSanRecon];
async function runCertIntel(ctx, opts = {}) {
    const outcome = await engine.runChecks(exports.CERTINTEL_CHECKS, ctx, {
        authorised: ctx.authorised, concurrency: 1, engineName: "certintel",
    });
    if (opts.onResult)
        for (const r of outcome.results)
            opts.onResult(r);
    return outcome;
}
