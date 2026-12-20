"use strict";
// API attack testing engine (v15) — REST · GraphQL · WebSocket · JWT ·
// OAuth · BOLA (IDOR) · parameter manipulation · fuzzing · rate limits ·
// endpoint discovery. Read-mostly by default; mutating probes (mass
// assignment, fuzzing POSTs) run only on authorised runs. Findings can
// carry reproducible evidence records via the engine store.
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
exports.APITEST_CHECKS = exports.API_DISCOVERY_PATHS = void 0;
exports.discoverApis = discoverApis;
exports.runApiTests = runApiTests;
const net_1 = require("./net");
const engine = __importStar(require("./engine"));
async function req(url, init = {}, timeoutMs = 8000) {
    const t0 = Date.now();
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), timeoutMs);
    try {
        const res = await (0, net_1.proxyFetch)(url, { ...init, signal: ctl.signal, redirect: "manual" });
        const headers = {};
        res.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
        const body = (await res.text().catch(() => "")).slice(0, 300_000);
        return { status: res.status, headers, body, ms: Date.now() - t0 };
    }
    catch {
        return { status: 0, headers: {}, body: "", ms: Date.now() - t0 };
    }
    finally {
        clearTimeout(t);
    }
}
// ---------------------------------------------------------------------------
// 10. API endpoint discovery (also feeds the other checks)
// ---------------------------------------------------------------------------
exports.API_DISCOVERY_PATHS = [
    "/openapi.json", "/swagger.json", "/v2/api-docs", "/v3/api-docs",
    "/api-docs", "/swagger-ui.html", "/graphql", "/graphiql",
    "/.well-known/openid-configuration", "/.well-known/security.txt",
    "/api", "/api/v1", "/api/v2", "/socket.io/?EIO=4&transport=polling",
];
async function discoverApis(baseUrl) {
    const b = baseUrl.replace(/\/+$/, "");
    const out = [];
    for (const p of exports.API_DISCOVERY_PATHS) {
        const r = await req(b + p);
        if (!r.status || r.status >= 400)
            continue;
        const body = r.body;
        if (/"swagger"\s*:|"openapi"\s*:/.test(body)) {
            const paths = [];
            try {
                const j = JSON.parse(body);
                if (j.paths)
                    paths.push(...Object.keys(j.paths).slice(0, 40).map((x) => x));
            }
            catch { /* partial doc */ }
            out.push({ url: b + p, kind: "openapi", paths });
        }
        else if (p === "/graphql" || p === "/graphiql" || /graphql/i.test(body.slice(0, 400))) {
            out.push({ url: b + p, kind: "graphql", paths: [] });
        }
        else if (p.startsWith("/socket.io")) {
            out.push({ url: b + p, kind: "websocket", paths: [] });
        }
        else if (p.includes("openid-configuration")) {
            out.push({ url: b + p, kind: "openid", paths: [] });
        }
        else if (/\[?\s*\{[^\]]*"href"/i.test(body.slice(0, 400)) || /"routes"\s*:/.test(body.slice(0, 400))) {
            out.push({ url: b + p, kind: "rest-list", paths: [] });
        }
        else {
            out.push({ url: b + p, kind: "other", paths: [] });
        }
    }
    return out;
}
const discovery = {
    id: "api.discovery", category: "API attack testing", title: "API endpoint discovery",
    async run(ctx) {
        const apis = await discoverApis(ctx.baseUrl);
        if (!apis.length)
            return [{ sev: "INFO", title: "API discovery", detail: "no OpenAPI/GraphQL/WebSocket/OpenID surfaces found on common paths" }];
        return apis.map((a) => ({
            sev: a.kind === "openapi" && a.paths.length > 8 ? "WARN" : "INFO",
            title: `API surface — ${a.kind} at ${a.url.replace(ctx.baseUrl.replace(/\/+$/, ""), "")}`,
            detail: a.paths.length ? `${a.paths.length} documented route(s): ${a.paths.slice(0, 6).join(", ")}${a.paths.length > 6 ? " …" : ""}` : `endpoint answered HTTP (content-type ${a.kind})`,
        }));
    },
};
// ---------------------------------------------------------------------------
// 2. REST security: method tampering + mass assignment
// ---------------------------------------------------------------------------
const rest = {
    id: "api.rest", category: "API attack testing", title: "REST security (methods, mass assignment)", mutating: true,
    async run(ctx) {
        const b = ctx.baseUrl.replace(/\/+$/, "");
        const results = [];
        const paths = ["/api/user", "/api/users", "/api/account", "/user", "/api"];
        for (const p of paths) {
            const opt = await req(b + p, { method: "OPTIONS" });
            const allow = opt.headers["allow"] ?? "";
            if (/\b(TRACE|PUT|DELETE)\b/i.test(allow) && !/401|403/.test(String(opt.status))) {
                results.push({ sev: "WARN", title: `REST — dangerous methods advertised on ${p}`, detail: `Allow: ${allow} (unauthenticated OPTIONS) — restrict verbs at the gateway` });
            }
            const trace = await req(b + p, { method: "TRACE" });
            if (trace.status === 200 && /TRACE|X-Custom/i.test(trace.body)) {
                results.push({ sev: "WARN", title: `REST — TRACE enabled on ${p}`, detail: "TRACE echoes request headers (XST risk); disable it" });
            }
        }
        // Mass assignment: extra privilege fields on a register/profile-ish POST.
        const r = await req(b + "/api/register", {
            method: "POST", headers: { "content-type": "application/json" },
            body: JSON.stringify({ user: "labscan-probe", role: "admin", admin: true, is_admin: 1 }),
        });
        if (r.status >= 200 && r.status < 300 && /"role"\s*:\s*"admin"|admin\s*[:=]\s*true/i.test(r.body)) {
            results.push({ sev: "FAIL", title: "REST — mass assignment accepted privilege fields", detail: "POST /api/register echoed role/admin fields back — allowlist server-side fields" });
        }
        return results.length ? results : [{ sev: "PASS", title: "REST — verbs and assignment look contained", detail: "no dangerous advertised methods, no TRACE echo, no privilege-field echo" }];
    },
};
// ---------------------------------------------------------------------------
// 3. GraphQL
// ---------------------------------------------------------------------------
const graphql = {
    id: "api.graphql", category: "API attack testing", title: "GraphQL security",
    async run(ctx) {
        const b = ctx.baseUrl.replace(/\/+$/, "");
        const endpoints = [b + "/graphql", b + "/api/graphql", b + "/graphiql"];
        for (const ep of endpoints) {
            const probe = await req(ep, {
                method: "POST", headers: { "content-type": "application/json" },
                body: JSON.stringify({ query: "{__typename}" }),
            });
            const isGql = /"data"\s*:/.test(probe.body) && /__typename|Query|Mutation/i.test(probe.body);
            if (!isGql && !/graphql/i.test(probe.body.slice(0, 300)))
                continue;
            const results = [];
            const intro = await req(ep, {
                method: "POST", headers: { "content-type": "application/json" },
                body: JSON.stringify({ query: "{__schema{types{name fields{name}}}}" }),
            });
            if (/"__schema"/.test(intro.body) && /"types"/.test(intro.body)) {
                results.push({ sev: "WARN", title: "GraphQL — full introspection open", detail: `unauthenticated introspection on ${ep} maps the entire schema; restrict __schema in production` });
            }
            const err = await req(ep, {
                method: "POST", headers: { "content-type": "application/json" },
                body: JSON.stringify({ query: "{nosuchfield}" }),
            });
            if (/Did you mean/i.test(err.body)) {
                results.push({ sev: "INFO", title: "GraphQL — field suggestions leak schema names", detail: "error messages suggest valid fields (helps attackers enumerate); disable suggestions" });
            }
            return results.length ? results : [{ sev: "PASS", title: "GraphQL — hardened", detail: `GraphQL at ${ep} resists introspection and suggestion probing` }];
        }
        return [{ sev: "INFO", title: "GraphQL", detail: "no GraphQL endpoint answered on common paths" }];
    },
};
// ---------------------------------------------------------------------------
// 4. WebSocket
// ---------------------------------------------------------------------------
const websocket = {
    id: "api.websocket", category: "API attack testing", title: "WebSocket security",
    async run(ctx) {
        let url;
        try {
            url = new URL(ctx.baseUrl);
        }
        catch {
            return [{ sev: "INFO", title: "WebSocket", detail: "unparsable URL" }];
        }
        const port = Number(url.port || (url.protocol === "https:" ? 443 : 80));
        const paths = ["/socket.io/?EIO=4&transport=websocket", "/ws", "/websocket", "/wss"];
        for (const p of paths) {
            try {
                const sock = await (0, net_1.connectViaProxy)(url.hostname, port);
                const text = await new Promise((resolve) => {
                    let acc = "";
                    sock.setTimeout(4000, () => { sock.destroy(); resolve(acc); });
                    sock.on("data", (d) => {
                        acc += d.toString("latin1");
                        if (acc.includes("\r\n\r\n")) {
                            sock.destroy();
                            resolve(acc);
                        }
                    });
                    sock.on("error", () => resolve(acc));
                    sock.on("close", () => resolve(acc));
                    sock.write(`GET ${p} HTTP/1.1\r\nHost: ${url.hostname}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n`);
                });
                if (/101 Switching Protocols/i.test(text)) {
                    return [{
                            sev: "WARN",
                            title: `WebSocket — unauthenticated upgrade accepted (${p})`,
                            detail: "handshake completed without cookies or tokens; require auth at upgrade time and validate Origin",
                        }];
                }
            }
            catch {
                /* next path */
            }
        }
        return [{ sev: "PASS", title: "WebSocket — no open upgrades", detail: "common WS paths refused unauthenticated handshakes" }];
    },
};
// ---------------------------------------------------------------------------
// 5. JWT security
// ---------------------------------------------------------------------------
const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g;
function b64json(part) {
    try {
        return JSON.parse(Buffer.from(part, "base64url").toString());
    }
    catch {
        return null;
    }
}
const jwtCheck = {
    id: "api.jwt", category: "API attack testing", title: "JWT security",
    async run(ctx) {
        const r = await req(ctx.baseUrl);
        const results = [];
        const seen = new Set();
        JWT_RE.lastIndex = 0;
        let m;
        while ((m = JWT_RE.exec(r.body + " " + JSON.stringify(r.headers))) !== null && seen.size < 4) {
            const tok = m[0];
            if (seen.has(tok))
                continue;
            seen.add(tok);
            const [h, p, sig] = tok.split(".");
            const header = b64json(h);
            const payload = b64json(p);
            if (!header || !payload)
                continue;
            const alg = String(header.alg ?? "");
            if (alg.toLowerCase() === "none" || sig === "") {
                results.push({ sev: "FAIL", title: "JWT — alg=none accepted-looking token in response", detail: `token header {alg:"${alg}"} — verify the API rejects unsigned tokens` });
            }
            else if (/^(HS256|HS384|HS512)$/.test(alg)) {
                results.push({ sev: "INFO", title: `JWT — ${alg} symmetric token present`, detail: `claims: ${JSON.stringify(payload).slice(0, 140)} — ensure the signing secret is strong (offline dictionary probe is in the payload lab)` });
            }
            if (!("exp" in payload)) {
                results.push({ sev: "WARN", title: "JWT — token without expiry", detail: "token claims carry no exp; add short-lived tokens + refresh rotation" });
            }
        }
        return results.length ? results : [{ sev: "PASS", title: "JWT — none visible in first-party responses", detail: "no embedded JWTs found to review" }];
    },
};
// ---------------------------------------------------------------------------
// 6. OAuth / OIDC configuration
// ---------------------------------------------------------------------------
const oauth = {
    id: "api.oauth", category: "API attack testing", title: "OAuth / OIDC security",
    async run(ctx) {
        const b = ctx.baseUrl.replace(/\/+$/, "");
        const well = await req(b + "/.well-known/openid-configuration");
        const results = [];
        if (well.status === 200 && /"authorization_endpoint"/.test(well.body)) {
            try {
                const j = JSON.parse(well.body);
                const redirect = String(j.redirect_uri_signing_values_supported ?? "");
                if (/[*]/.test(redirect)) {
                    results.push({ sev: "WARN", title: "OAuth — wildcard redirect support advertised", detail: "openid-configuration advertises wildcard redirect URIs; pin exact URIs" });
                }
            }
            catch { /* partial */ }
            if (!/PKCE|code_challenge_methods_supported/i.test(well.body)) {
                results.push({ sev: "INFO", title: "OAuth — PKCE not advertised", detail: "authorization-code flow without PKCE is replayable on public clients" });
            }
        }
        // state-less authorize hints in page HTML
        const page = await req(b + "/");
        if (/response_type\s*=\s*code/i.test(page.body) && !/[?&]state\s*=/.test(page.body)) {
            results.push({ sev: "WARN", title: "OAuth — authorize URL without state parameter", detail: "client-side authorize links omit state (CSRF on the callback); add and verify state" });
        }
        return results.length ? results : [{ sev: "PASS", title: "OAuth — no misconfiguration detected", detail: "no OIDC discovery issues or state-less authorize links found" }];
    },
};
// ---------------------------------------------------------------------------
// 7. BOLA / IDOR
// ---------------------------------------------------------------------------
const bola = {
    id: "api.bola", category: "API attack testing", title: "Broken object-level authorization (BOLA/IDOR)",
    async run(ctx) {
        const b = ctx.baseUrl.replace(/\/+$/, "");
        const objects = [b + "/api/user/1", b + "/api/user/2", b + "/api/orders/1", b + "/api/orders/2"];
        for (const [a, bb] of [[objects[0], objects[1]], [objects[2], objects[3]]]) {
            const r1 = await req(a);
            const r2 = await req(bb);
            if (r1.status === 200 && r2.status === 200 && r1.body !== r2.body && r1.body.length > 8) {
                return [{
                        sev: "WARN",
                        title: "BOLA — object IDs readable without authorization",
                        detail: `unauthenticated requests to ${a} and ${bb} both returned distinct objects (HTTP 200) — enforce per-object authz checks`,
                    }];
            }
        }
        return [{ sev: "PASS", title: "BOLA — object access gated", detail: "sequential object IDs were not served unauthenticated" }];
    },
};
// ---------------------------------------------------------------------------
// 8. Parameter manipulation
// ---------------------------------------------------------------------------
const paramManip = {
    id: "api.params", category: "API attack testing", title: "Parameter manipulation",
    async run(ctx) {
        const b = ctx.baseUrl.replace(/\/+$/, "");
        const cases = [
            `${b}/api/items?role=admin`, `${b}/api/items?admin=true`, `${b}/api/items?price=-1`,
            `${b}/api/items?limit=99999`, `${b}/api/items?debug=1`,
        ];
        const base = await req(b + "/api/items");
        for (const u of cases) {
            const r = await req(u);
            if (r.status === 200 && base.status !== 200) {
                return [{ sev: "WARN", title: "Parameter manipulation — unexpected parameter honoured", detail: `${u.replace(b, "")} changed the outcome (baseline ${base.status} → 200) — allowlist query parameters` }];
            }
            if (r.status === 200 && base.status === 200 && /stack\s*trace|at\s+\w+\.\w+\s*\(|Traceback|exception/i.test(r.body) && !/stack\s*trace|Traceback/i.test(base.body)) {
                return [{ sev: "WARN", title: "Parameter manipulation — stack trace leaked", detail: `${u.replace(b, "")} produced a stack trace — disable debug error pages` }];
            }
        }
        return [{ sev: "PASS", title: "Parameter manipulation — contained", detail: "unexpected parameters did not change behaviour or leak traces" }];
    },
};
// ---------------------------------------------------------------------------
// 9. API fuzzing
// ---------------------------------------------------------------------------
const fuzz = {
    id: "api.fuzz", category: "API attack testing", title: "API fuzzing (type confusion)", mutating: true,
    async run(ctx) {
        const b = ctx.baseUrl.replace(/\/+$/, "");
        const evils = [
            { id: null }, { id: [] }, { id: {} }, { id: -1 }, { id: 99999999 },
            { id: "A".repeat(4000) }, { id: { $gt: "" } }, { id: "<script>x</script>" },
        ];
        for (const ep of [b + "/api/lookup", b + "/api/search"]) {
            for (const e of evils) {
                const r = await req(ep, {
                    method: "POST", headers: { "content-type": "application/json" },
                    body: JSON.stringify(e),
                });
                if (r.status >= 500 && /Error:|TypeError|at \w+\.|Traceback|Cannot read|undefined is not/i.test(r.body)) {
                    return [{
                            sev: "WARN",
                            title: `API fuzzing — verbose 500 at ${ep.replace(b, "")}`,
                            detail: `payload ${JSON.stringify(e).slice(0, 60)} produced a stack trace (HTTP ${r.status}); handle type errors generically`,
                        }];
                }
            }
        }
        return [{ sev: "PASS", title: "API fuzzing — inputs contained", detail: "type-confused payloads produced no verbose errors" }];
    },
};
// ---------------------------------------------------------------------------
// 1. Rate-limit testing
// ---------------------------------------------------------------------------
const rateLimit = {
    id: "api.ratelimit", category: "API attack testing", title: "Rate-limit testing",
    async run(ctx) {
        const b = ctx.baseUrl.replace(/\/+$/, "");
        const ep = b + "/login";
        const statuses = [];
        for (let i = 0; i < 15; i++) {
            const r = await req(ep, {
                method: "POST", headers: { "content-type": "application/json" },
                body: JSON.stringify({ user: "labscan-probe", pass: "labscan-probe" }),
            });
            statuses.push(r.status);
            if (r.status === 429) {
                return [{ sev: "PASS", title: "Rate limiting active", detail: `login throttled after ${i + 1} rapid attempts (HTTP 429)` }];
            }
        }
        if (statuses.some((s) => s > 0)) {
            return [{ sev: "WARN", title: "No rate limiting on login burst", detail: `15 rapid credential attempts all answered (${statuses.filter(Boolean).slice(0, 5).join(", ")}…) — add per-IP/per-account throttling` }];
        }
        return [{ sev: "INFO", title: "Rate limiting", detail: "login endpoint not reachable for burst testing" }];
    },
};
exports.APITEST_CHECKS = [
    discovery, rest, graphql, websocket, jwtCheck, oauth, bola, paramManip, fuzz, rateLimit,
];
async function runApiTests(ctx, opts = {}) {
    const outcome = await engine.runChecks(exports.APITEST_CHECKS, ctx, {
        authorised: ctx.authorised,
        concurrency: 3,
        engineName: "apitest",
    });
    if (opts.onResult)
        for (const r of outcome.results)
            opts.onResult(r);
    return outcome;
}
