// ---------------------------------------------------------------------------
// Header strength audit — QUALITY of security headers (not mere presence,
// which the base HTTP audit already covers). CSP weakness scoring, HSTS
// durability, frame policy coherence, cookie flag depth. Read-only GETs.
// ---------------------------------------------------------------------------

import * as engine from "./engine";

export interface HeaderQualityContext {
  baseUrl: string;
  target: string;
  authorised: boolean;
  effort: number;
  fetchLike?: (url: string, init?: { headers?: Record<string, string> }) => Promise<{ status: number; headers: Record<string, string>; body: string }>;
}

async function defaultFetch(url: string, init: { headers?: Record<string, string> } = {}): Promise<{ status: number; headers: Record<string, string>; body: string }> {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const { proxyFetch } = require("./net") as typeof import("./net");
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 8000);
  try {
    const res = await proxyFetch(url, { ...init, signal: ctl.signal, redirect: "manual" });
    const headers: Record<string, string> = {};
    res.headers.forEach((v: string, k: string) => { headers[k.toLowerCase()] = v; });
    return { status: res.status, headers, body: (await res.text().catch(() => "")).slice(0, 60_000) };
  } catch {
    return { status: 0, headers: {}, body: "" };
  } finally { clearTimeout(t); }
}

function fetcherOf(ctx: HeaderQualityContext) {
  return ctx.fetchLike ?? defaultFetch;
}

const cspStrength: engine.CheckSpec<HeaderQualityContext> = {
  id: "headers.csp-strength",
  category: "Header strength",
  title: "CSP strength",
  async run(ctx) {
    const r = await fetcherOf(ctx)(ctx.baseUrl + "/");
    if (r.status === 0) return [{ sev: "INFO", title: "CSP strength", detail: "main page did not answer" }];
    const csp = r.headers["content-security-policy"] || r.headers["content-security-policy-report-only"] || "";
    if (!csp) return [{ sev: "INFO", title: "CSP strength", detail: "no CSP present — the base header audit reports presence" }];
    const weak: string[] = [];
    const directives: Record<string, string> = {};
    for (const part of csp.split(";")) {
      const [k, ...rest] = part.trim().split(/\s+/);
      if (k) directives[k.toLowerCase()] = rest.join(" ");
    }
    const scriptSrc = directives["script-src"] || directives["default-src"] || "";
    if (/\bunsafe-inline\b/.test(scriptSrc)) weak.push("script-src allows unsafe-inline");
    if (/\bunsafe-eval\b/.test(scriptSrc)) weak.push("script-src allows unsafe-eval");
    if (/(^|\s)\*(\s|$)/.test(scriptSrc)) weak.push("script-src uses a bare * wildcard");
    if (!directives["object-src"]) weak.push("missing object-src (plugin execution)");
    if (!directives["base-uri"]) weak.push("missing base-uri (base-tag hijack)");
    if (!directives["frame-ancestors"] && !(r.headers["x-frame-options"] || "")) weak.push("no frame-ancestors/XFO (clickjacking)");
    if (r.headers["content-security-policy-report-only"]) weak.push("CSP is report-only (not enforced)");
    if (weak.length) return [{ sev: "WARN", title: "CSP strength", detail: weak.join("; ") }];
    return [{ sev: "PASS", title: "CSP strength", detail: `CSP present with ${Object.keys(directives).length} directives and no unsafe-inline/eval/wildcard` }];
  },
};

const hstsStrength: engine.CheckSpec<HeaderQualityContext> = {
  id: "headers.hsts-strength",
  category: "Header strength",
  title: "HSTS durability",
  async run(ctx) {
    const r = await fetcherOf(ctx)(ctx.baseUrl + "/");
    if (r.status === 0) return [{ sev: "INFO", title: "HSTS durability", detail: "main page did not answer" }];
    const h = r.headers["strict-transport-security"] || "";
    if (!h) return [{ sev: "INFO", title: "HSTS durability", detail: "no HSTS header (presence is reported by the base audit)" }];
    const max = parseInt((/max-age=(\d+)/i.exec(h) || [])[1] || "0", 10);
    const notes: string[] = [];
    if (max < 2592000) notes.push(`max-age ${max}s is under 30 days`);
    if (!/includesubdomains/i.test(h)) notes.push("no includeSubDomains");
    if (!/preload/i.test(h)) notes.push("not preload-eligible");
    if (notes.length) return [{ sev: "WARN", title: "HSTS durability", detail: notes.join("; ") }];
    return [{ sev: "PASS", title: "HSTS durability", detail: `max-age ${max}s with includeSubDomains + preload` }];
  },
};

const cookieDepth: engine.CheckSpec<HeaderQualityContext> = {
  id: "headers.cookie-flags",
  category: "Header strength",
  title: "Cookie flag depth",
  async run(ctx) {
    const r = await fetcherOf(ctx)(ctx.baseUrl + "/");
    if (r.status === 0) return [{ sev: "INFO", title: "Cookie flag depth", detail: "main page did not answer" }];
    const raw = r.headers["set-cookie"] || "";
    const cookies = raw.split(/,(?=\s*[^;=\s]+=)/).map((c) => c.trim()).filter(Boolean);
    if (!cookies.length) return [{ sev: "PASS", title: "Cookie flag depth", detail: "no cookies set on the main page" }];
    const problems: string[] = [];
    for (const c of cookies) {
      const name = (c.split("=")[0] || "").trim();
      const lower = c.toLowerCase();
      const flags: string[] = [];
      if (!/;\s*httponly\b/i.test(lower)) flags.push("HttpOnly");
      if (!/;\s*secure\b/i.test(lower) && ctx.baseUrl.startsWith("https")) flags.push("Secure");
      if (!/;\s*samesite=/i.test(lower)) flags.push("SameSite");
      else if (/samesite=none/i.test(lower) && !/;\s*secure\b/i.test(lower)) flags.push("SameSite=None needs Secure");
      if (flags.length) problems.push(`${name || "?"} missing ${flags.join("+")}`);
    }
    if (problems.length) return [{ sev: "WARN", title: "Cookie flag depth", detail: problems.slice(0, 6).join("; ") + (problems.length > 6 ? `; +${problems.length - 6} more` : "") }];
    return [{ sev: "PASS", title: "Cookie flag depth", detail: `all ${cookies.length} cookie(s) carry HttpOnly/Secure/SameSite` }];
  },
};

export const HEADERQUALITY_CHECKS: engine.CheckSpec<HeaderQualityContext>[] = [cspStrength, hstsStrength, cookieDepth];

export async function runHeaderQuality(
  ctx: HeaderQualityContext,
  opts: { onResult?: (r: engine.CheckResult & { checkId: string; category: string }) => void } = {},
): Promise<engine.RunOutcome> {
  const outcome = await engine.runChecks(HEADERQUALITY_CHECKS, ctx, {
    authorised: ctx.authorised, concurrency: 2, engineName: "headerquality",
  });
  if (opts.onResult) for (const r of outcome.results) opts.onResult(r);
  return outcome;
}
