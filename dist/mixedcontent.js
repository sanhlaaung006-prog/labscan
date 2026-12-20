"use strict";
// ---------------------------------------------------------------------------
// Mixed content audit — on HTTPS pages, find http:// subresources, insecure
// form actions and insecure frames. Read-only GETs.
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
exports.MIXEDCONTENT_CHECKS = void 0;
exports.runMixedContent = runMixedContent;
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
        return { status: res.status, headers, body: (await res.text().catch(() => "")).slice(0, 200_000) };
    }
    catch {
        return { status: 0, headers: {}, body: "" };
    }
    finally {
        clearTimeout(t);
    }
}
const mixedContent = {
    id: "mixed.content",
    category: "Mixed content",
    title: "Mixed content",
    async run(ctx) {
        if (!ctx.baseUrl.startsWith("https://")) {
            return [{ sev: "INFO", title: "Mixed content", detail: "page is not served over HTTPS — mixed content does not apply" }];
        }
        const f = ctx.fetchLike ?? defaultFetch;
        const r = await f(ctx.baseUrl + "/");
        if (r.status === 0)
            return [{ sev: "INFO", title: "Mixed content", detail: "main page did not answer" }];
        const scripts = [];
        const frames = [];
        const forms = [];
        const others = [];
        for (const m of r.body.matchAll(/<(script|iframe|frame)[^>]+src=["'](http:\/\/[^"']+)["']/gi)) {
            (m[1].toLowerCase() === "script" ? scripts : frames).push(m[2]);
        }
        for (const m of r.body.matchAll(/<form[^>]+action=["'](http:\/\/[^"']+)["']/gi))
            forms.push(m[1]);
        for (const m of r.body.matchAll(/<(img|link|audio|video|source)[^>]+(?:src|href)=["'](http:\/\/[^"']+)["']/gi))
            others.push(m[2]);
        const out = [];
        const total = scripts.length + frames.length + forms.length + others.length;
        if (!total)
            return [{ sev: "PASS", title: "Mixed content", detail: "no http:// subresources found on the HTTPS page" }];
        if (scripts.length)
            out.push({ sev: "WARN", title: "Mixed content — active", detail: `${scripts.length} script(s) load over plain http (blocked or attacker-injectable): ${scripts.slice(0, 3).join(", ")}` });
        if (frames.length)
            out.push({ sev: "WARN", title: "Mixed content — frames", detail: `${frames.length} frame(s) over plain http: ${frames.slice(0, 3).join(", ")}` });
        if (forms.length)
            out.push({ sev: "WARN", title: "Insecure form action", detail: `${forms.length} form(s) submit credentials/data over plain http: ${forms.slice(0, 3).join(", ")}` });
        if (others.length)
            out.push({ sev: "INFO", title: "Mixed content — passive", detail: `${others.length} image/style/media resource(s) over plain http (privacy + integrity)` });
        return out;
    },
};
exports.MIXEDCONTENT_CHECKS = [mixedContent];
async function runMixedContent(ctx, opts = {}) {
    const outcome = await engine.runChecks(exports.MIXEDCONTENT_CHECKS, ctx, {
        authorised: ctx.authorised, concurrency: 1, engineName: "mixedcontent",
    });
    if (opts.onResult)
        for (const r of outcome.results)
            opts.onResult(r);
    return outcome;
}
