// ---------------------------------------------------------------------------
// Well-known & robots audit — RFC 9116 security.txt, robots.txt advertised
// paths, sitemap.xml inventory + foreign-host entries. Read-only GETs.
// ---------------------------------------------------------------------------

import * as engine from "./engine";

export interface WellKnownCtx {
  baseUrl: string;
  target: string;
  authorised: boolean;
  effort: number;
  fetchLike?: (url: string) => Promise<{ status: number; headers: Record<string, string>; body: string }>;
}

async function defaultFetch(url: string): Promise<{ status: number; headers: Record<string, string>; body: string }> {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const { proxyFetch } = require("./net") as typeof import("./net");
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 8000);
  try {
    const res = await proxyFetch(url, { signal: ctl.signal, redirect: "manual" });
    const headers: Record<string, string> = {};
    res.headers.forEach((v: string, k: string) => { headers[k.toLowerCase()] = v; });
    return { status: res.status, headers, body: (await res.text().catch(() => "")).slice(0, 120_000) };
  } catch {
    return { status: 0, headers: {}, body: "" };
  } finally { clearTimeout(t); }
}

const SENSITIVE_PATH = /\/(admin|backup|private|config|secret|internal|staging|\.git|\.env|phpmyadmin|wp-admin|actuator|console)/i;

const securityTxt: engine.CheckSpec<WellKnownCtx> = {
  id: "wellknown.securitytxt",
  category: "Well-known & robots",
  title: "security.txt (RFC 9116)",
  async run(ctx) {
    const f = ctx.fetchLike ?? defaultFetch;
    let txt = "";
    for (const p of ["/.well-known/security.txt", "/security.txt"]) {
      const r = await f(ctx.baseUrl + p);
      if (r.status === 200 && /contact\s*:/i.test(r.body)) { txt = r.body; break; }
    }
    if (!txt) return [{ sev: "INFO", title: "security.txt (RFC 9116)", detail: "no security.txt published — researchers have no coordinated disclosure contact" }];
    const problems: string[] = [];
    if (!/^contact\s*:/im.test(txt)) problems.push("missing Contact");
    const exp = /^expires\s*:\s*(.+)$/im.exec(txt);
    if (!exp) problems.push("missing Expires");
    else if (Number.isNaN(Date.parse(exp[1].trim())) === false && Date.parse(exp[1].trim()) < Date.now()) problems.push(`expired ${exp[1].trim()}`);
    if (!/^policy\s*:/im.test(txt)) problems.push("no Policy link");
    if (problems.length) return [{ sev: "WARN", title: "security.txt (RFC 9116)", detail: `published but incomplete: ${problems.join("; ")}` }];
    return [{ sev: "PASS", title: "security.txt (RFC 9116)", detail: "valid security.txt with Contact, Expires and Policy" }];
  },
};

const robotsSitemap: engine.CheckSpec<WellKnownCtx> = {
  id: "wellknown.robots",
  category: "Well-known & robots",
  title: "robots.txt & sitemap.xml",
  async run(ctx) {
    const f = ctx.fetchLike ?? defaultFetch;
    const out: engine.CheckResult[] = [];
    const rb = await f(ctx.baseUrl + "/robots.txt");
    if (rb.status === 200 && rb.body.trim()) {
      const disallows = [...rb.body.matchAll(/^disallow:\s*(\S+)/gim)].map((m) => m[1]).filter((p) => p && p !== "/");
      const sitemaps = [...rb.body.matchAll(/^sitemap:\s*(\S+)/gim)].map((m) => m[1]);
      const sensitive = disallows.filter((p) => SENSITIVE_PATH.test(p));
      if (sensitive.length) out.push({ sev: "WARN", title: "robots.txt advertises sensitive paths", detail: `${sensitive.length} Disallow entries look sensitive (${sensitive.slice(0, 4).join(", ")}) — map and test these first` });
      else out.push({ sev: "INFO", title: "robots.txt & sitemap.xml", detail: `robots.txt present — ${disallows.length} Disallow entr${disallows.length === 1 ? "y" : "ies"}, ${sitemaps.length} sitemap link(s)` });
    } else {
      out.push({ sev: "INFO", title: "robots.txt & sitemap.xml", detail: "no robots.txt (nothing advertised, nothing hidden)" });
    }
    const sm = await f(ctx.baseUrl + "/sitemap.xml");
    if (sm.status === 200 && /<loc>/i.test(sm.body)) {
      const locs = [...sm.body.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)].map((m) => m[1]);
      const host = (() => { try { return new URL(ctx.baseUrl).hostname; } catch { return ""; } })();
      const foreign = locs.filter((u) => { try { const h = new URL(u).hostname; return host && h !== host && !h.endsWith("." + host); } catch { return false; } });
      out.push({ sev: "INFO", title: "Sitemap inventory", detail: `${locs.length} URL(s) advertised in sitemap.xml` });
      if (foreign.length) out.push({ sev: "WARN", title: "Sitemap hosts foreign domains", detail: `${foreign.length} sitemap entries point off-site (${[...new Set(foreign.map((u) => { try { return new URL(u).hostname; } catch { return u; } }))].slice(0, 3).join(", ")}) — scope/poisoning review` });
    }
    if (!out.length) out.push({ sev: "PASS", title: "robots.txt & sitemap.xml", detail: "no robots.txt or sitemap.xml content to review" });
    return out;
  },
};

export const WELLKNOWN_CHECKS: engine.CheckSpec<WellKnownCtx>[] = [securityTxt, robotsSitemap];

export async function runWellKnown(
  ctx: WellKnownCtx,
  opts: { onResult?: (r: engine.CheckResult & { checkId: string; category: string }) => void } = {},
): Promise<engine.RunOutcome> {
  const outcome = await engine.runChecks(WELLKNOWN_CHECKS, ctx, {
    authorised: ctx.authorised, concurrency: 2, engineName: "wellknown",
  });
  if (opts.onResult) for (const r of outcome.results) opts.onResult(r);
  return outcome;
}
