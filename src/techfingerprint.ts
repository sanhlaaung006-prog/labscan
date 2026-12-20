// ---------------------------------------------------------------------------
// Technology fingerprint module (WSTG-INFO-08 style).
// Detects server/framework/CMS/JS stacks from headers, cookies, meta tags and
// body signatures; inventories third-party script origins (supply-chain
// surface) and flags scripts without Subresource Integrity.
// Read-only GETs. Runs through the shared CheckSpec engine.
// ---------------------------------------------------------------------------

import * as engine from "./engine";

export interface TechContext {
  baseUrl: string;
  target: string;
  authorised: boolean;
  effort: number;
  fetchLike?: TechFetcher;
}

export interface TechResp {
  status: number;
  headers: Record<string, string>;
  body: string;
}

export type TechFetcher = (url: string, init?: { headers?: Record<string, string> }) => Promise<TechResp>;

async function defaultFetch(url: string, init: { headers?: Record<string, string> } = {}): Promise<TechResp> {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const { proxyFetch } = require("./net") as typeof import("./net");
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 8000);
  try {
    const res = await proxyFetch(url, { ...init, signal: ctl.signal, redirect: "manual" });
    const headers: Record<string, string> = {};
    res.headers.forEach((v: string, k: string) => { headers[k.toLowerCase()] = v; });
    const body = (await res.text().catch(() => "")).slice(0, 200_000);
    return { status: res.status, headers, body };
  } catch {
    return { status: 0, headers: {}, body: "" };
  } finally {
    clearTimeout(t);
  }
}

function fetcherOf(ctx: TechContext): TechFetcher {
  return ctx.fetchLike ?? defaultFetch;
}

interface Sig {
  name: string;
  headers?: Record<string, RegExp>;
  cookies?: RegExp;
  body?: RegExp;
  generator?: RegExp;
}

/** Cheap, high-confidence signatures (no external fingerprint database). */
const SIGNATURES: Sig[] = [
  { name: "nginx", headers: { server: /nginx/i } },
  { name: "Apache HTTP Server", headers: { server: /apache/i } },
  { name: "Microsoft IIS", headers: { server: /microsoft-iis/i } },
  { name: "Caddy", headers: { server: /caddy/i } },
  { name: "Cloudflare", headers: { server: /cloudflare/i }, body: /cf-ray|cloudflare/i },
  { name: "Varnish", headers: { "x-cache": /varnish|hit|miss/i, server: /varnish/i } },
  { name: "PHP", headers: { "x-powered-by": /php\/?([\d.]+)?/i } },
  { name: "ASP.NET", headers: { "x-powered-by": /asp\.net/i, "x-aspnet-version": /./ } },
  { name: "Express (Node.js)", headers: { "x-powered-by": /express/i } },
  { name: "Next.js", body: /__next_data__|\/_next\// },
  { name: "Nuxt", body: /__NUXT__|\/_nuxt\// },
  { name: "WordPress", generator: /wordpress/i, body: /wp-content\/|wp-login\.php/ },
  { name: "Drupal", headers: { "x-generator": /drupal/i }, generator: /drupal/i, body: /drupal-settings-json|sites\/default\/files/ },
  { name: "Joomla", generator: /joomla/i, body: /\/media\/jui\// },
  { name: "Django", cookies: /csrftoken|__django/i, body: /csrfmiddlewaretoken/ },
  { name: "Laravel", cookies: /laravel_session|xsrf-token/i },
  { name: "Ruby on Rails", cookies: /_session_id/i, headers: { "x-runtime": /./ } },
  { name: "Spring / Tomcat", cookies: /jsessionid/i },
  { name: "Java (JSP)", body: /\.jsp\b/ },
  { name: "jQuery", body: /jquery[.-](\d+\.\d+(\.\d+)?)/i },
  { name: "React", body: /data-reactroot|__reactContainer|react\.production/i },
  { name: "Vue", body: /data-v-[0-9a-f]{8}|vue\.runtime|__VUE__/ },
  { name: "Angular", body: /ng-version|ng-app|__ng/ },
  { name: "Bootstrap", body: /bootstrap(\.min)?\.(css|js)/ },
  { name: "Google Analytics", body: /google-analytics\.com|gtag\(|ga\('/ },
  { name: "Google Tag Manager", body: /googletagmanager\.com/ },
  { name: "Matomo / Piwik", body: /matomo\.js|piwik\.js/ },
  { name: "Hotjar", body: /hotjar\.com/ },
];

function versionOf(re: RegExp, text: string): string | null {
  const m = re.exec(text);
  return m && m[1] ? m[1] : null;
}

const techFingerprint: engine.CheckSpec<TechContext> = {
  id: "tech.fingerprint",
  category: "Technology fingerprint",
  title: "Technology stack",
  async run(ctx) {
    const out: engine.CheckResult[] = [];
    const f = fetcherOf(ctx);
    const r = await f(ctx.baseUrl + "/");
    if (r.status === 0) return [{ sev: "INFO", title: "Technology stack", detail: "main page did not answer — fingerprint skipped" }];
    const headerBlob = Object.entries(r.headers).map(([k, v]) => `${k}: ${v}`).join("\n");
    const gen = /<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i.exec(r.body);
    const cookieBlob = r.headers["set-cookie"] || "";
    const found: string[] = [];
    for (const s of SIGNATURES) {
      let hit = false;
      if (s.headers) hit = Object.entries(s.headers).some(([k, re]) => re.test(headerBlob) && new RegExp(`^${k}:`, "im").test(headerBlob) ? re.test(`${k}: ${r.headers[k] ?? ""}`) || re.test(headerBlob) : false);
      if (!hit && s.cookies) hit = s.cookies.test(cookieBlob);
      if (!hit && s.generator) hit = s.generator.test(gen ? gen[1] : "");
      if (!hit && s.body) hit = s.body.test(r.body);
      if (hit) {
        let label = s.name;
        if (s.name === "PHP") { const v = versionOf(/php\/?([\d.]+)/i, r.headers["x-powered-by"] || ""); if (v) label += ` ${v}`; }
        if (s.name === "nginx") { const v = versionOf(/nginx\/([\d.]+)/i, r.headers["server"] || ""); if (v) label += ` ${v}`; }
        if (s.name === "Apache HTTP Server") { const v = versionOf(/apache\/([\d.]+)/i, r.headers["server"] || ""); if (v) label += ` ${v}`; }
        if (s.name === "jQuery") { const v = versionOf(/jquery[.-](\d+\.\d+(?:\.\d+)?)/i, r.body); if (v) label += ` ${v}`; }
        found.push(label);
      }
    }
    if (found.length) out.push({ sev: "INFO", title: "Technology stack", detail: `detected: ${found.slice(0, 12).join(", ")}${found.length > 12 ? `, +${found.length - 12} more` : ""}` });
    else out.push({ sev: "INFO", title: "Technology stack", detail: "no known stack signatures matched (obscured or static site)" });

    // Version disclosure = WSTG-INFO-08 finding.
    const disclosed: string[] = [];
    for (const h of ["server", "x-powered-by", "x-aspnet-version", "x-runtime", "x-generator"]) {
      const v = r.headers[h];
      if (v && /\d+\.\d+/.test(v)) disclosed.push(`${h}: ${v}`);
    }
    if (disclosed.length) out.push({ sev: "WARN", title: "Version disclosure", detail: `${disclosed.join(" · ")} — exact versions help attackers pick exploits` });
    else out.push({ sev: "PASS", title: "Version disclosure", detail: "no exact software versions disclosed in headers" });
    return out;
  },
};

const thirdParty: engine.CheckSpec<TechContext> = {
  id: "tech.thirdparty",
  category: "Technology fingerprint",
  title: "Third-party script surface",
  async run(ctx) {
    const f = fetcherOf(ctx);
    const r = await f(ctx.baseUrl + "/");
    if (r.status === 0) return [{ sev: "INFO", title: "Third-party script surface", detail: "main page did not answer" }];
    const host = (() => { try { return new URL(ctx.baseUrl).hostname; } catch { return ctx.target; } })();
    const srcs = [...r.body.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)].map((m) => m[1]);
    const origins = new Set<string>();
    let total = 0, noSri = 0;
    for (const raw of srcs) {
      try {
        const u = new URL(raw, ctx.baseUrl + "/");
        total++;
        if (u.hostname && u.hostname !== host && !u.hostname.endsWith("." + host)) origins.add(u.hostname);
        const tag = r.body.slice(Math.max(0, r.body.indexOf(raw) - 200), r.body.indexOf(raw) + 100);
        if (!/integrity=/i.test(tag)) noSri++;
      } catch { /* relative or malformed */ }
    }
    const out: engine.CheckResult[] = [];
    if (!total) return [{ sev: "PASS", title: "Third-party script surface", detail: "no external <script src> tags on the main page" }];
    out.push({ sev: "INFO", title: "Third-party script surface", detail: `${total} script(s), third-party origins: ${origins.size ? [...origins].slice(0, 8).join(", ") : "none (first-party only)"}` });
    if (noSri > 0) out.push({ sev: "WARN", title: "Subresource Integrity gaps", detail: `${noSri}/${total} scripts load without integrity= hashes — a CDN compromise executes on your page` });
    else out.push({ sev: "PASS", title: "Subresource Integrity gaps", detail: "all external scripts carry integrity hashes" });
    if (origins.size > 10) out.push({ sev: "WARN", title: "Supply-chain surface", detail: `${origins.size} third-party script origins — each one is a hijack path into this page` });
    return out;
  },
};

export const TECHFINGERPRINT_CHECKS: engine.CheckSpec<TechContext>[] = [techFingerprint, thirdParty];

export async function runTechFingerprint(
  ctx: TechContext,
  opts: { onResult?: (r: engine.CheckResult & { checkId: string; category: string }) => void } = {},
): Promise<engine.RunOutcome> {
  const outcome = await engine.runChecks(TECHFINGERPRINT_CHECKS, ctx, {
    authorised: ctx.authorised, concurrency: 2, engineName: "techfingerprint",
  });
  if (opts.onResult) for (const r of outcome.results) opts.onResult(r);
  return outcome;
}
