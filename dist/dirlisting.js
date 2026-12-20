"use strict";
// ---------------------------------------------------------------------------
// Directory listing detection (WSTG-CONF-04) — common upload/static dirs
// served with autoindex. Read-only GETs.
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
exports.DIRLISTING_CHECKS = void 0;
exports.runDirListing = runDirListing;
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
        return { status: res.status, headers, body: (await res.text().catch(() => "")).slice(0, 80_000) };
    }
    catch {
        return { status: 0, headers: {}, body: "" };
    }
    finally {
        clearTimeout(t);
    }
}
const DIRS = ["/images/", "/img/", "/uploads/", "/upload/", "/files/", "/static/", "/assets/", "/backup/", "/data/", "/logs/", "/tmp/", "/css/", "/js/", "/media/"];
const LISTING = /(<title>\s*Index of \/|Index of \/[^<]*<\/title>|Directory listing for |To Parent Directory|<h1>Index of|autoindex)/i;
const SENSITIVE = /\.(sql|bak|zip|tar|gz|env|key|pem|log)\b|\/(backup|dump|db|private)/i;
const dirListing = {
    id: "dir.listing",
    category: "Directory listing",
    title: "Directory listing",
    async run(ctx) {
        const f = ctx.fetchLike ?? defaultFetch;
        const listings = [];
        let checked = 0;
        for (const dir of DIRS) {
            checked++;
            const r = await f(ctx.baseUrl + dir);
            if (r.status === 0 || r.status !== 200)
                continue;
            if (!LISTING.test(r.body))
                continue;
            const entries = (r.body.match(/<a\s+href=/gi) || []).length;
            listings.push({ dir, entries, sensitive: SENSITIVE.test(r.body) });
        }
        const out = [];
        if (!listings.length)
            return [{ sev: "PASS", title: "Directory listing", detail: `no autoindex pages across ${checked} common directories` }];
        const bad = listings.filter((l) => l.sensitive);
        const rows = listings.map((l) => `${l.dir} (${l.entries} entries${l.sensitive ? ", sensitive names" : ""})`).slice(0, 5);
        out.push({ sev: bad.length ? "FAIL" : "WARN", title: "Directory listing", detail: `${listings.length} listing(s) open: ${rows.join("; ")}${bad.length ? " — sensitive file names exposed" : ""}` });
        return out;
    },
};
exports.DIRLISTING_CHECKS = [dirListing];
async function runDirListing(ctx, opts = {}) {
    const outcome = await engine.runChecks(exports.DIRLISTING_CHECKS, ctx, {
        authorised: ctx.authorised, concurrency: 3, engineName: "dirlisting",
    });
    if (opts.onResult)
        for (const r of outcome.results)
            opts.onResult(r);
    return outcome;
}
