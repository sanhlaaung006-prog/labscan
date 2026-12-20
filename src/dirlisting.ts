// ---------------------------------------------------------------------------
// Directory listing detection (WSTG-CONF-04) — common upload/static dirs
// served with autoindex. Read-only GETs.
// ---------------------------------------------------------------------------

import * as engine from "./engine";

export interface DirListingCtx {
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
    return { status: res.status, headers, body: (await res.text().catch(() => "")).slice(0, 80_000) };
  } catch {
    return { status: 0, headers: {}, body: "" };
  } finally { clearTimeout(t); }
}

const DIRS = ["/images/", "/img/", "/uploads/", "/upload/", "/files/", "/static/", "/assets/", "/backup/", "/data/", "/logs/", "/tmp/", "/css/", "/js/", "/media/"];
const LISTING = /(<title>\s*Index of \/|Index of \/[^<]*<\/title>|Directory listing for |To Parent Directory|<h1>Index of|autoindex)/i;
const SENSITIVE = /\.(sql|bak|zip|tar|gz|env|key|pem|log)\b|\/(backup|dump|db|private)/i;

const dirListing: engine.CheckSpec<DirListingCtx> = {
  id: "dir.listing",
  category: "Directory listing",
  title: "Directory listing",
  async run(ctx) {
    const f = ctx.fetchLike ?? defaultFetch;
    const listings: { dir: string; entries: number; sensitive: boolean }[] = [];
    let checked = 0;
    for (const dir of DIRS) {
      checked++;
      const r = await f(ctx.baseUrl + dir);
      if (r.status === 0 || r.status !== 200) continue;
      if (!LISTING.test(r.body)) continue;
      const entries = (r.body.match(/<a\s+href=/gi) || []).length;
      listings.push({ dir, entries, sensitive: SENSITIVE.test(r.body) });
    }
    const out: engine.CheckResult[] = [];
    if (!listings.length) return [{ sev: "PASS", title: "Directory listing", detail: `no autoindex pages across ${checked} common directories` }];
    const bad = listings.filter((l) => l.sensitive);
    const rows = listings.map((l) => `${l.dir} (${l.entries} entries${l.sensitive ? ", sensitive names" : ""})`).slice(0, 5);
    out.push({ sev: bad.length ? "FAIL" : "WARN", title: "Directory listing", detail: `${listings.length} listing(s) open: ${rows.join("; ")}${bad.length ? " — sensitive file names exposed" : ""}` });
    return out;
  },
};

export const DIRLISTING_CHECKS: engine.CheckSpec<DirListingCtx>[] = [dirListing];

export async function runDirListing(
  ctx: DirListingCtx,
  opts: { onResult?: (r: engine.CheckResult & { checkId: string; category: string }) => void } = {},
): Promise<engine.RunOutcome> {
  const outcome = await engine.runChecks(DIRLISTING_CHECKS, ctx, {
    authorised: ctx.authorised, concurrency: 3, engineName: "dirlisting",
  });
  if (opts.onResult) for (const r of outcome.results) opts.onResult(r);
  return outcome;
}
