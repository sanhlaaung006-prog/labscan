// ---------------------------------------------------------------------------
// Mixed content audit — on HTTPS pages, find http:// subresources, insecure
// form actions and insecure frames. Read-only GETs.
// ---------------------------------------------------------------------------

import * as engine from "./engine";

export interface MixedContext {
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
    return { status: res.status, headers, body: (await res.text().catch(() => "")).slice(0, 200_000) };
  } catch {
    return { status: 0, headers: {}, body: "" };
  } finally { clearTimeout(t); }
}

const mixedContent: engine.CheckSpec<MixedContext> = {
  id: "mixed.content",
  category: "Mixed content",
  title: "Mixed content",
  async run(ctx) {
    if (!ctx.baseUrl.startsWith("https://")) {
      return [{ sev: "INFO", title: "Mixed content", detail: "page is not served over HTTPS — mixed content does not apply" }];
    }
    const f = ctx.fetchLike ?? defaultFetch;
    const r = await f(ctx.baseUrl + "/");
    if (r.status === 0) return [{ sev: "INFO", title: "Mixed content", detail: "main page did not answer" }];
    const scripts: string[] = [];
    const frames: string[] = [];
    const forms: string[] = [];
    const others: string[] = [];
    for (const m of r.body.matchAll(/<(script|iframe|frame)[^>]+src=["'](http:\/\/[^"']+)["']/gi)) {
      (m[1].toLowerCase() === "script" ? scripts : frames).push(m[2]);
    }
    for (const m of r.body.matchAll(/<form[^>]+action=["'](http:\/\/[^"']+)["']/gi)) forms.push(m[1]);
    for (const m of r.body.matchAll(/<(img|link|audio|video|source)[^>]+(?:src|href)=["'](http:\/\/[^"']+)["']/gi)) others.push(m[2]);
    const out: engine.CheckResult[] = [];
    const total = scripts.length + frames.length + forms.length + others.length;
    if (!total) return [{ sev: "PASS", title: "Mixed content", detail: "no http:// subresources found on the HTTPS page" }];
    if (scripts.length) out.push({ sev: "WARN", title: "Mixed content — active", detail: `${scripts.length} script(s) load over plain http (blocked or attacker-injectable): ${scripts.slice(0, 3).join(", ")}` });
    if (frames.length) out.push({ sev: "WARN", title: "Mixed content — frames", detail: `${frames.length} frame(s) over plain http: ${frames.slice(0, 3).join(", ")}` });
    if (forms.length) out.push({ sev: "WARN", title: "Insecure form action", detail: `${forms.length} form(s) submit credentials/data over plain http: ${forms.slice(0, 3).join(", ")}` });
    if (others.length) out.push({ sev: "INFO", title: "Mixed content — passive", detail: `${others.length} image/style/media resource(s) over plain http (privacy + integrity)` });
    return out;
  },
};

export const MIXEDCONTENT_CHECKS: engine.CheckSpec<MixedContext>[] = [mixedContent];

export async function runMixedContent(
  ctx: MixedContext,
  opts: { onResult?: (r: engine.CheckResult & { checkId: string; category: string }) => void } = {},
): Promise<engine.RunOutcome> {
  const outcome = await engine.runChecks(MIXEDCONTENT_CHECKS, ctx, {
    authorised: ctx.authorised, concurrency: 1, engineName: "mixedcontent",
  });
  if (opts.onResult) for (const r of outcome.results) opts.onResult(r);
  return outcome;
}
