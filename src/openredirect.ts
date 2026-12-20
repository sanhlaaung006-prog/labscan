// ---------------------------------------------------------------------------
// Open redirect scanner (WSTG-INPV-01) — user-controllable redirect params on
// the main page and common entry paths. Read-only GETs with benign payloads.
// ---------------------------------------------------------------------------

import * as engine from "./engine";

export interface RedirectCtx {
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
    return { status: res.status, headers, body: (await res.text().catch(() => "")).slice(0, 40_000) };
  } catch {
    return { status: 0, headers: {}, body: "" };
  } finally { clearTimeout(t); }
}

const PARAMS = ["next", "url", "redirect", "redir", "return", "returnTo", "return_url", "dest", "continue", "target"];
const PAYLOADS = ["https://evil.lab.test/hook", "//evil.lab.test/hook"];
const PATHS = ["/", "/login", "/redirect"];

const openRedirect: engine.CheckSpec<RedirectCtx> = {
  id: "redirect.open",
  category: "Open redirect",
  title: "Open redirect",
  async run(ctx) {
    const f = ctx.fetchLike ?? defaultFetch;
    const vulnerable: string[] = [];
    const reflected: string[] = [];
    let tried = 0;
    for (const path of PATHS) {
      for (const param of PARAMS) {
        for (const payload of PAYLOADS) {
          if (tried >= 30) break;
          tried++;
          const url = ctx.baseUrl + path + (path.includes("?") ? "&" : "?") + param + "=" + encodeURIComponent(payload);
          const r = await f(url);
          if (r.status === 0) continue;
          const loc = r.headers["location"] || "";
          const goesEvil = /evil\.lab\.test/i.test(loc);
          const bodyEvil = r.body.includes("evil.lab.test");
          if (goesEvil) vulnerable.push(`${param} on ${path} → Location: ${loc.slice(0, 80)}`);
          else if (bodyEvil && /window\.location|location\.href|meta[^>]+refresh|<a[^>]+href=["']https?:\/\/evil/i.test(r.body)) {
            vulnerable.push(`${param} on ${path} → body-level redirect to evil.lab.test`);
          } else if (bodyEvil) reflected.push(`${param} on ${path}`);
        }
      }
    }
    const out: engine.CheckResult[] = [];
    if (vulnerable.length) out.push({ sev: "FAIL", title: "Open redirect", detail: `${vulnerable.length} redirector(s) sent browsers to evil.lab.test — phishing/OAuth-bypass vector: ${vulnerable.slice(0, 3).join("; ")}` });
    else out.push({ sev: "PASS", title: "Open redirect", detail: `${tried} parameter probes — no parameter redirected off-site` });
    if (reflected.length) out.push({ sev: "INFO", title: "Redirect param reflection", detail: `${reflected.length} parameter(s) reflected the target URL without redirecting (review for filter gaps)` });
    return out;
  },
};

export const OPENREDIRECT_CHECKS: engine.CheckSpec<RedirectCtx>[] = [openRedirect];

export async function runOpenRedirect(
  ctx: RedirectCtx,
  opts: { onResult?: (r: engine.CheckResult & { checkId: string; category: string }) => void } = {},
): Promise<engine.RunOutcome> {
  const outcome = await engine.runChecks(OPENREDIRECT_CHECKS, ctx, {
    authorised: ctx.authorised, concurrency: 3, engineName: "openredirect",
  });
  if (opts.onResult) for (const r of outcome.results) opts.onResult(r);
  return outcome;
}
