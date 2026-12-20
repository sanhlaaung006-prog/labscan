"use strict";
// ---------------------------------------------------------------------------
// TLS protocol matrix — does the server still accept deprecated TLS 1.0/1.1?
// Handshake attempts per version (bounded, one handshake each). The seam is
// injectable for tests; default uses node:tls with explicit version bounds.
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
exports.TLSDEEP_CHECKS = void 0;
exports.runTlsDeep = runTlsDeep;
const engine = __importStar(require("./engine"));
function hostOf(ctx) {
    return (ctx.host ?? ctx.target).replace(/^\[|\]$/g, "").split(":")[0] || ctx.target;
}
function defaultProbe(host, port, servername, version, timeoutMs) {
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
        const sock = tls.connect({
            host, port, servername,
            rejectUnauthorized: false,
            minVersion: version,
            maxVersion: version,
            timeout: timeoutMs,
        }, () => done(true));
        sock.on("error", () => done(false));
        sock.on("timeout", () => done(false));
        setTimeout(() => done(false), timeoutMs + 400);
    });
}
const protocolMatrix = {
    id: "tls.protocol-matrix",
    category: "TLS protocol matrix",
    title: "TLS protocol versions",
    async run(ctx) {
        const host = hostOf(ctx);
        const probe = ctx.versionProbe ?? defaultProbe;
        const versions = ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"];
        const supported = {};
        for (const v of versions)
            supported[v] = await probe(host, ctx.port ?? 443, ctx.servername ?? host, v, 3500);
        const out = [];
        const deprecated = ["TLSv1", "TLSv1.1"].filter((v) => supported[v]);
        const modern = ["TLSv1.2", "TLSv1.3"].filter((v) => supported[v]);
        if (deprecated.length) {
            out.push({ sev: "WARN", title: "Deprecated TLS accepted", detail: `${deprecated.join(" and ")} still negotiated — POODLE/BEAST-class attacks and PCI-DSS failures` });
        }
        else {
            out.push({ sev: "PASS", title: "Deprecated TLS accepted", detail: "TLS 1.0/1.1 handshakes refused" });
        }
        out.push({
            sev: "INFO",
            title: "TLS protocol versions",
            detail: `matrix: ${versions.map((v) => `${v}=${supported[v] ? "yes" : "no"}`).join(" · ")}${modern.length === 0 ? " — no modern TLS (broken or non-TLS service)" : ""}`,
        });
        return out;
    },
};
exports.TLSDEEP_CHECKS = [protocolMatrix];
async function runTlsDeep(ctx, opts = {}) {
    const outcome = await engine.runChecks(exports.TLSDEEP_CHECKS, ctx, {
        authorised: ctx.authorised, concurrency: 1, engineName: "tlsdeep",
    });
    if (opts.onResult)
        for (const r of outcome.results)
            opts.onResult(r);
    return outcome;
}
