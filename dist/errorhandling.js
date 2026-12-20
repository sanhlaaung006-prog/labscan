"use strict";
// ---------------------------------------------------------------------------
// Error verbosity audit — provoke 404/500-class responses and look for stack
// traces, framework debug pages and version leaks (WSTG-ERRH). Read-only GETs.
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
exports.ERRORHANDLING_CHECKS = void 0;
exports.runErrorHandling = runErrorHandling;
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
const LEAKS = [
    { name: "ASP.NET yellow-screen stack trace", re: /Server Error in|System\.[A-Za-z.]+Exception|Compilation Error/i, sev: "WARN" },
    { name: "Java stack trace", re: /at [a-z]+\.[a-zA-Z0-9_]+\.[a-zA-Z0-9_]+\([A-Za-z0-9_.]+\.java:\d+\)/i, sev: "WARN" },
    { name: "PHP error/stack trace", re: /(Fatal error|Warning|Parse error):\s.+ in .+ on line \d+/i, sev: "WARN" },
    { name: "Python traceback", re: /Traceback \(most recent call last\):[\s\S]{0,400}/i, sev: "WARN" },
    { name: "Flask/Werkzeug debugger", re: /Werkzeug Debugger|The debugger caught an exception/i, sev: "FAIL" },
    { name: "Django debug page", re: /Django Version:|Exception Value:|Exception Type:/i, sev: "WARN" },
    { name: "Rails error page", re: /Rails \d|Action Controller: Exception caught/i, sev: "WARN" },
    { name: "Express error dump", re: /at Layer\.handle|node_modules\/express/i, sev: "WARN" },
    { name: "Tomcat default error page", re: /Apache Tomcat\/[\d.]+|type Exception report/i, sev: "WARN" },
    { name: "Nginx version on error page", re: /nginx\/[\d.]+/i, sev: "INFO" },
    { name: "Server path disclosure", re: /(\/var\/www\/|\/home\/[a-z]+\/|C:\\\\inetpub\\\\|\/usr\/share\/nginx)/i, sev: "WARN" },
];
const errorVerbosity = {
    id: "error.verbosity",
    category: "Error verbosity",
    title: "Error verbosity",
    async run(ctx) {
        const f = ctx.fetchLike ?? defaultFetch;
        const probes = [
            ctx.baseUrl + "/labscan-no-such-page-" + Date.now().toString(36),
            ctx.baseUrl + "/%00%01%02-broken-" + Date.now().toString(36),
        ];
        const hits = new Map();
        let answered = 0;
        for (const u of probes) {
            const r = await f(u);
            if (r.status === 0)
                continue;
            answered++;
            for (const sig of LEAKS) {
                if (sig.re.test(r.body)) {
                    const prev = hits.get(sig.name);
                    if (!prev || (prev === "INFO" && sig.sev !== "INFO"))
                        hits.set(sig.name, sig.sev);
                }
            }
        }
        if (!answered)
            return [{ sev: "INFO", title: "Error verbosity", detail: "error probes did not answer" }];
        const out = [];
        if (!hits.size)
            return [{ sev: "PASS", title: "Error verbosity", detail: "error pages are generic — no stack traces, debug pages or path leaks" }];
        for (const [name, sev] of hits)
            out.push({ sev, title: `Error leak: ${name}`, detail: `error response exposes ${name.toLowerCase()} — reveals internals/framework versions to attackers` });
        return out;
    },
};
exports.ERRORHANDLING_CHECKS = [errorVerbosity];
async function runErrorHandling(ctx, opts = {}) {
    const outcome = await engine.runChecks(exports.ERRORHANDLING_CHECKS, ctx, {
        authorised: ctx.authorised, concurrency: 1, engineName: "errorhandling",
    });
    if (opts.onResult)
        for (const r of outcome.results)
            opts.onResult(r);
    return outcome;
}
