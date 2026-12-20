// ---------------------------------------------------------------------------
// Host header injection — poisoned Host/X-Forwarded-* handling: off-site
// redirects or reflected absolute links (cache poison / password-reset
// poisoning class). Read-only GETs with an inert marker host.
// ---------------------------------------------------------------------------

import * as engine from "./engine";

export interface HostInjectionCtx {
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
    return { status: res.status, headers, body: (await res.text().catch(() => "")).slice(0, 80_000) };
  } catch {
    return { status: 0, headers: {}, body: "" };
  } finally { clearTimeout(t); }
}

const EVIL = "poison.lab.test";
const VARIANTS: { label: string; headers: Record<string, string> }[] = [
  { label: "Host header", headers: { Host: EVIL } },
  { label: "X-Forwarded-Host", headers: { "X-Forwarded-Host": EVIL } },
  { label: "X-Forwarded-Server", headers: { "X-Forwarded-Server": EVIL } },
  { label: "Forwarded", headers: { Forwarded: `host=${EVIL};proto=https` } },
];

const hostInjection: engine.CheckSpec<HostInjectionCtx> = {
  id: "host.injection",
  category: "Host header injection",
  title: "Host header injection",
  async run(ctx) {
    const f = ctx.fetchLike ?? defaultFetch;
    const out: engine.CheckResult[] = [];
    const badRedirects: string[] = [];
    const reflections: string[] = [];
    for (const v of VARIANTS) {
      for (const path of ["/", "/login"]) {
        const r = await f(ctx.baseUrl + path, { headers: v.headers });
        if (r.status === 0) continue;
        const loc = r.headers["location"] || "";
        if (new RegExp(`https?:\\\\?/\\\\?/${EVIL.replace(".", "\\.")}`, "i").test(loc)) badRedirects.push(`${v.label}${path === "/login" ? " (login)" : ""} → Location ${loc.slice(0, 70)}`);
        const re = new RegExp(`https?:\\\\?/\\\\?/${EVIL.replace(".", "\\.")}`, "gi");
        const count = (r.body.match(re) || []).length;
        if (count) reflections.push(`${v.label}${path === "/login" ? " (login)" : ""} ×${count}`);
      }
    }
    if (badRedirects.length) out.push({ sev: "FAIL", title: "Host header injection", detail: `redirects to the injected host via ${badRedirects.slice(0, 3).join("; ")} — cache/password-reset poisoning possible` });
    else if (reflections.length) out.push({ sev: "WARN", title: "Host header injection", detail: `injected host reflected in page links (${reflections.slice(0, 4).join("; ")}) — check caching + absolute URL generation` });
    else out.push({ sev: "PASS", title: "Host header injection", detail: "Host/X-Forwarded-* poisoning produced no off-site redirects or reflected absolute links" });
    return out;
  },
};

export const HOSTINJECTION_CHECKS: engine.CheckSpec<HostInjectionCtx>[] = [hostInjection];

export async function runHostInjection(
  ctx: HostInjectionCtx,
  opts: { onResult?: (r: engine.CheckResult & { checkId: string; category: string }) => void } = {},
): Promise<engine.RunOutcome> {
  const outcome = await engine.runChecks(HOSTINJECTION_CHECKS, ctx, {
    authorised: ctx.authorised, concurrency: 2, engineName: "hostinjection",
  });
  if (opts.onResult) for (const r of outcome.results) opts.onResult(r);
  return outcome;
}
