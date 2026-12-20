// ---------------------------------------------------------------------------
// Error verbosity audit — provoke 404/500-class responses and look for stack
// traces, framework debug pages and version leaks (WSTG-ERRH). Read-only GETs.
// ---------------------------------------------------------------------------

import * as engine from "./engine";

export interface ErrorCtx {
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

interface LeakSig { name: string; re: RegExp; sev: engine.Sev; }

const LEAKS: LeakSig[] = [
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

const errorVerbosity: engine.CheckSpec<ErrorCtx> = {
  id: "error.verbosity",
  category: "Error verbosity",
  title: "Error verbosity",
  async run(ctx) {
    const f = ctx.fetchLike ?? defaultFetch;
    const probes = [
      ctx.baseUrl + "/labscan-no-such-page-" + Date.now().toString(36),
      ctx.baseUrl + "/%00%01%02-broken-" + Date.now().toString(36),
    ];
    const hits = new Map<string, engine.Sev>();
    let answered = 0;
    for (const u of probes) {
      const r = await f(u);
      if (r.status === 0) continue;
      answered++;
      for (const sig of LEAKS) {
        if (sig.re.test(r.body)) {
          const prev = hits.get(sig.name);
          if (!prev || (prev === "INFO" && sig.sev !== "INFO")) hits.set(sig.name, sig.sev);
        }
      }
    }
    if (!answered) return [{ sev: "INFO", title: "Error verbosity", detail: "error probes did not answer" }];
    const out: engine.CheckResult[] = [];
    if (!hits.size) return [{ sev: "PASS", title: "Error verbosity", detail: "error pages are generic — no stack traces, debug pages or path leaks" }];
    for (const [name, sev] of hits) out.push({ sev, title: `Error leak: ${name}`, detail: `error response exposes ${name.toLowerCase()} — reveals internals/framework versions to attackers` });
    return out;
  },
};

export const ERRORHANDLING_CHECKS: engine.CheckSpec<ErrorCtx>[] = [errorVerbosity];

export async function runErrorHandling(
  ctx: ErrorCtx,
  opts: { onResult?: (r: engine.CheckResult & { checkId: string; category: string }) => void } = {},
): Promise<engine.RunOutcome> {
  const outcome = await engine.runChecks(ERRORHANDLING_CHECKS, ctx, {
    authorised: ctx.authorised, concurrency: 1, engineName: "errorhandling",
  });
  if (opts.onResult) for (const r of outcome.results) opts.onResult(r);
  return outcome;
}
