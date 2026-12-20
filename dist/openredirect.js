"use strict";
// ---------------------------------------------------------------------------
// Open redirect scanner (WSTG-INPV-01) — user-controllable redirect params on
// the main page and common entry paths. Read-only GETs with benign payloads.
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
exports.OPENREDIRECT_CHECKS = void 0;
exports.runOpenRedirect = runOpenRedirect;
const engine = __importStar(require("./engine"));
async function defaultFetch(url) {
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const { proxyFetch } = require("./net");
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), 8000);
    try {
        const res = await proxyFetch(url, { signal: ctl.signal, redirect: "manual" });
        const headers = {};
        res.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
        return { status: res.status, headers, body: (await res.text().catch(() => "")).slice(0, 40_000) };
    }
    catch {
        return { status: 0, headers: {}, body: "" };
    }
    finally {
        clearTimeout(t);
    }
}
const PARAMS = ["next", "url", "redirect", "redir", "return", "returnTo", "return_url", "dest", "continue", "target"];
const PAYLOADS = ["https://evil.lab.test/hook", "//evil.lab.test/hook"];
const PATHS = ["/", "/login", "/redirect"];
const openRedirect = {
    id: "redirect.open",
    category: "Open redirect",
    title: "Open redirect",
    async run(ctx) {
        const f = ctx.fetchLike ?? defaultFetch;
        const vulnerable = [];
        const reflected = [];
        let tried = 0;
        for (const path of PATHS) {
            for (const param of PARAMS) {
                for (const payload of PAYLOADS) {
                    if (tried >= 30)
                        break;
                    tried++;
                    const url = ctx.baseUrl + path + (path.includes("?") ? "&" : "?") + param + "=" + encodeURIComponent(payload);
                    const r = await f(url);
                    if (r.status === 0)
                        continue;
                    const loc = r.headers["location"] || "";
                    const goesEvil = /evil\.lab\.test/i.test(loc);
                    const bodyEvil = r.body.includes("evil.lab.test");
                    if (goesEvil)
                        vulnerable.push(`${param} on ${path} → Location: ${loc.slice(0, 80)}`);
                    else if (bodyEvil && /window\.location|location\.href|meta[^>]+refresh|<a[^>]+href=["']https?:\/\/evil/i.test(r.body)) {
                        vulnerable.push(`${param} on ${path} → body-level redirect to evil.lab.test`);
                    }
                    else if (bodyEvil)
                        reflected.push(`${param} on ${path}`);
                }
            }
        }
        const out = [];
        if (vulnerable.length)
            out.push({ sev: "FAIL", title: "Open redirect", detail: `${vulnerable.length} redirector(s) sent browsers to evil.lab.test — phishing/OAuth-bypass vector: ${vulnerable.slice(0, 3).join("; ")}` });
        else
            out.push({ sev: "PASS", title: "Open redirect", detail: `${tried} parameter probes — no parameter redirected off-site` });
        if (reflected.length)
            out.push({ sev: "INFO", title: "Redirect param reflection", detail: `${reflected.length} parameter(s) reflected the target URL without redirecting (review for filter gaps)` });
        return out;
    },
};
exports.OPENREDIRECT_CHECKS = [openRedirect];
async function runOpenRedirect(ctx, opts = {}) {
    const outcome = await engine.runChecks(exports.OPENREDIRECT_CHECKS, ctx, {
        authorised: ctx.authorised, concurrency: 3, engineName: "openredirect",
    });
    if (opts.onResult)
        for (const r of outcome.results)
            opts.onResult(r);
    return outcome;
}
