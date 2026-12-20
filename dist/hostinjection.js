"use strict";
// ---------------------------------------------------------------------------
// Host header injection — poisoned Host/X-Forwarded-* handling: off-site
// redirects or reflected absolute links (cache poison / password-reset
// poisoning class). Read-only GETs with an inert marker host.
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
exports.HOSTINJECTION_CHECKS = void 0;
exports.runHostInjection = runHostInjection;
const engine = __importStar(require("./engine"));
async function defaultFetch(url, init = {}) {
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const { proxyFetch } = require("./net");
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), 8000);
    try {
        const res = await proxyFetch(url, { ...init, signal: ctl.signal, redirect: "manual" });
        const headers = {};
        res.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
        return { status: res.status, headers, body: (await res.text().catch(() => "")).slice(0, 80_000) };
    }
    catch {
        return { status: 0, headers: {}, body: "" };
    }
    finally {
        clearTimeout(t);
    }
}
const EVIL = "poison.lab.test";
const VARIANTS = [
    { label: "Host header", headers: { Host: EVIL } },
    { label: "X-Forwarded-Host", headers: { "X-Forwarded-Host": EVIL } },
    { label: "X-Forwarded-Server", headers: { "X-Forwarded-Server": EVIL } },
    { label: "Forwarded", headers: { Forwarded: `host=${EVIL};proto=https` } },
];
const hostInjection = {
    id: "host.injection",
    category: "Host header injection",
    title: "Host header injection",
    async run(ctx) {
        const f = ctx.fetchLike ?? defaultFetch;
        const out = [];
        const badRedirects = [];
        const reflections = [];
        for (const v of VARIANTS) {
            for (const path of ["/", "/login"]) {
                const r = await f(ctx.baseUrl + path, { headers: v.headers });
                if (r.status === 0)
                    continue;
                const loc = r.headers["location"] || "";
                if (new RegExp(`https?:\\\\?/\\\\?/${EVIL.replace(".", "\\.")}`, "i").test(loc))
                    badRedirects.push(`${v.label}${path === "/login" ? " (login)" : ""} → Location ${loc.slice(0, 70)}`);
                const re = new RegExp(`https?:\\\\?/\\\\?/${EVIL.replace(".", "\\.")}`, "gi");
                const count = (r.body.match(re) || []).length;
                if (count)
                    reflections.push(`${v.label}${path === "/login" ? " (login)" : ""} ×${count}`);
            }
        }
        if (badRedirects.length)
            out.push({ sev: "FAIL", title: "Host header injection", detail: `redirects to the injected host via ${badRedirects.slice(0, 3).join("; ")} — cache/password-reset poisoning possible` });
        else if (reflections.length)
            out.push({ sev: "WARN", title: "Host header injection", detail: `injected host reflected in page links (${reflections.slice(0, 4).join("; ")}) — check caching + absolute URL generation` });
        else
            out.push({ sev: "PASS", title: "Host header injection", detail: "Host/X-Forwarded-* poisoning produced no off-site redirects or reflected absolute links" });
        return out;
    },
};
exports.HOSTINJECTION_CHECKS = [hostInjection];
async function runHostInjection(ctx, opts = {}) {
    const outcome = await engine.runChecks(exports.HOSTINJECTION_CHECKS, ctx, {
        authorised: ctx.authorised, concurrency: 2, engineName: "hostinjection",
    });
    if (opts.onResult)
        for (const r of outcome.results)
            opts.onResult(r);
    return outcome;
}
