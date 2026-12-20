"use strict";
// ---------------------------------------------------------------------------
// Well-known & robots audit — RFC 9116 security.txt, robots.txt advertised
// paths, sitemap.xml inventory + foreign-host entries. Read-only GETs.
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
exports.WELLKNOWN_CHECKS = void 0;
exports.runWellKnown = runWellKnown;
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
        return { status: res.status, headers, body: (await res.text().catch(() => "")).slice(0, 120_000) };
    }
    catch {
        return { status: 0, headers: {}, body: "" };
    }
    finally {
        clearTimeout(t);
    }
}
const SENSITIVE_PATH = /\/(admin|backup|private|config|secret|internal|staging|\.git|\.env|phpmyadmin|wp-admin|actuator|console)/i;
const securityTxt = {
    id: "wellknown.securitytxt",
    category: "Well-known & robots",
    title: "security.txt (RFC 9116)",
    async run(ctx) {
        const f = ctx.fetchLike ?? defaultFetch;
        let txt = "";
        for (const p of ["/.well-known/security.txt", "/security.txt"]) {
            const r = await f(ctx.baseUrl + p);
            if (r.status === 200 && /contact\s*:/i.test(r.body)) {
                txt = r.body;
                break;
            }
        }
        if (!txt)
            return [{ sev: "INFO", title: "security.txt (RFC 9116)", detail: "no security.txt published — researchers have no coordinated disclosure contact" }];
        const problems = [];
        if (!/^contact\s*:/im.test(txt))
            problems.push("missing Contact");
        const exp = /^expires\s*:\s*(.+)$/im.exec(txt);
        if (!exp)
            problems.push("missing Expires");
        else if (Number.isNaN(Date.parse(exp[1].trim())) === false && Date.parse(exp[1].trim()) < Date.now())
            problems.push(`expired ${exp[1].trim()}`);
        if (!/^policy\s*:/im.test(txt))
            problems.push("no Policy link");
        if (problems.length)
            return [{ sev: "WARN", title: "security.txt (RFC 9116)", detail: `published but incomplete: ${problems.join("; ")}` }];
        return [{ sev: "PASS", title: "security.txt (RFC 9116)", detail: "valid security.txt with Contact, Expires and Policy" }];
    },
};
const robotsSitemap = {
    id: "wellknown.robots",
    category: "Well-known & robots",
    title: "robots.txt & sitemap.xml",
    async run(ctx) {
        const f = ctx.fetchLike ?? defaultFetch;
        const out = [];
        const rb = await f(ctx.baseUrl + "/robots.txt");
        if (rb.status === 200 && rb.body.trim()) {
            const disallows = [...rb.body.matchAll(/^disallow:\s*(\S+)/gim)].map((m) => m[1]).filter((p) => p && p !== "/");
            const sitemaps = [...rb.body.matchAll(/^sitemap:\s*(\S+)/gim)].map((m) => m[1]);
            const sensitive = disallows.filter((p) => SENSITIVE_PATH.test(p));
            if (sensitive.length)
                out.push({ sev: "WARN", title: "robots.txt advertises sensitive paths", detail: `${sensitive.length} Disallow entries look sensitive (${sensitive.slice(0, 4).join(", ")}) — map and test these first` });
            else
                out.push({ sev: "INFO", title: "robots.txt & sitemap.xml", detail: `robots.txt present — ${disallows.length} Disallow entr${disallows.length === 1 ? "y" : "ies"}, ${sitemaps.length} sitemap link(s)` });
        }
        else {
            out.push({ sev: "INFO", title: "robots.txt & sitemap.xml", detail: "no robots.txt (nothing advertised, nothing hidden)" });
        }
        const sm = await f(ctx.baseUrl + "/sitemap.xml");
        if (sm.status === 200 && /<loc>/i.test(sm.body)) {
            const locs = [...sm.body.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)].map((m) => m[1]);
            const host = (() => { try {
                return new URL(ctx.baseUrl).hostname;
            }
            catch {
                return "";
            } })();
            const foreign = locs.filter((u) => { try {
                const h = new URL(u).hostname;
                return host && h !== host && !h.endsWith("." + host);
            }
            catch {
                return false;
            } });
            out.push({ sev: "INFO", title: "Sitemap inventory", detail: `${locs.length} URL(s) advertised in sitemap.xml` });
            if (foreign.length)
                out.push({ sev: "WARN", title: "Sitemap hosts foreign domains", detail: `${foreign.length} sitemap entries point off-site (${[...new Set(foreign.map((u) => { try {
                            return new URL(u).hostname;
                        }
                        catch {
                            return u;
                        } }))].slice(0, 3).join(", ")}) — scope/poisoning review` });
        }
        if (!out.length)
            out.push({ sev: "PASS", title: "robots.txt & sitemap.xml", detail: "no robots.txt or sitemap.xml content to review" });
        return out;
    },
};
exports.WELLKNOWN_CHECKS = [securityTxt, robotsSitemap];
async function runWellKnown(ctx, opts = {}) {
    const outcome = await engine.runChecks(exports.WELLKNOWN_CHECKS, ctx, {
        authorised: ctx.authorised, concurrency: 2, engineName: "wellknown",
    });
    if (opts.onResult)
        for (const r of outcome.results)
            opts.onResult(r);
    return outcome;
}
