import { promises as dns } from "node:dns";

export async function mapLimit<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let idx = 0;
  async function worker(): Promise<void> {
    while (idx < items.length) {
      const i = idx++;
      out[i] = await fn(items[i]);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, () => worker()));
  return out;
}

// ---------------- subdomains ----------------

export interface SubFound { host: string; ips: string[]; }

export async function bruteSubdomains(
  domain: string,
  words: string[],
  concurrency = 40,
): Promise<{ found: SubFound[]; wildcard: boolean; tried: number }> {
  let wildcard = false;
  try {
    const probe = `zz${Math.random().toString(36).slice(2, 10)}.${domain}`;
    await dns.resolve4(probe);
    wildcard = true;
  } catch { /* no wildcard */ }
  const found: SubFound[] = [];
  await mapLimit(words, concurrency, async (w) => {
    const host = `${w}.${domain}`;
    try {
      const ips = await dns.resolve4(host);
      if (ips.length) found.push({ host, ips });
      return;
    } catch { /* try v6 */ }
    try {
      const ips6 = await dns.resolve6(host);
      if (ips6.length) found.push({ host, ips: ips6 });
    } catch { /* not found */ }
  });
  found.sort((a, b) => a.host.localeCompare(b.host));
  return { found, wildcard, tried: words.length };
}

// ---------------- paths ----------------

export interface PathHit { path: string; status: number; len: number; sig: string; }

const UA = "LabScope/1.0 (+authorised lab scanner)";

async function fetchStatus(url: string): Promise<{ status: number; len: number }> {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 8000);
  try {
    const res = await fetch(url, {
      redirect: "manual",
      headers: { "user-agent": UA },
      signal: ctl.signal,
    });
    const cl = parseInt(res.headers.get("content-length") ?? "", 10);
    const status = res.status;
    try { await res.body?.cancel(); } catch { /* ignore */ }
    return { status, len: Number.isNaN(cl) ? -1 : cl };
  } finally {
    clearTimeout(t);
  }
}

export async function brutePaths(
  base: string,
  paths: string[],
  concurrency = 15,
): Promise<{ hits: PathHit[]; baselineSig: string | null; tried: number; suppressed: number }> {
  let baselineSig: string | null = null;
  try {
    const rnd = "/zz" + Math.random().toString(36).slice(2, 12);
    const b = await fetchStatus(base + rnd);
    baselineSig = `${b.status}:${b.len}`;
  } catch { /* ignore */ }
  const hits: PathHit[] = [];
  let suppressed = 0;
  await mapLimit(paths, concurrency, async (p) => {
    try {
      const r = await fetchStatus(base + p);
      const sig = `${r.status}:${r.len}`;
      if (baselineSig && sig === baselineSig) { suppressed++; return; }
      if ([200, 301, 302, 401, 403, 500].includes(r.status)) {
        hits.push({ path: p, status: r.status, len: r.len, sig });
      }
    } catch { /* ignore */ }
  });
  hits.sort((a, b) => a.path.localeCompare(b.path));
  return { hits, baselineSig, tried: paths.length, suppressed };
}

export const SENSITIVE_PATH_HINTS = [
  ".git/", ".env", "wp-config", ".bak", "backup", "credentials", "id_rsa", "id_dsa",
  ".aws/", "config.php", "settings.json", "secrets", "private.key", "server.key", "heapdump",
  "phpinfo", "actuator/env", ".npmrc",
];

// ---------------- login brute (lab only, bounded) ----------------

export interface Creds { user: string; pass: string; }

export async function bruteLogin(
  loginUrl: string,
  pairs: Creds[],
  opts: { maxAttempts: number; delayMs: number; userField: string; passField: string },
): Promise<{ found: Creds | null; tried: number }> {
  let tried = 0;
  for (const { user, pass } of pairs) {
    if (tried >= opts.maxAttempts) break;
    tried++;
    try {
      const body = new URLSearchParams({ [opts.userField]: user, [opts.passField]: pass }).toString();
      const ctl = new AbortController();
      const t = setTimeout(() => ctl.abort(), 8000);
      let res: Response;
      try {
        res = await fetch(loginUrl, {
          method: "POST",
          redirect: "manual",
          headers: { "content-type": "application/x-www-form-urlencoded", "user-agent": UA },
          body,
          signal: ctl.signal,
        });
      } finally {
        clearTimeout(t);
      }
      const loc = res.headers.get("location") ?? "";
      const text = await res.text().catch(() => "");
      const failWords = /invalid|incorrect|failed|wrong|denied|try again|no such user/i.test(text);
      const okWords = /welcome|dashboard|logout|sign out|my account/i.test(text);
      const success =
        (res.status >= 300 && res.status < 400 && !/login|signin|sign-in|auth/i.test(loc)) ||
        (res.status === 200 && okWords && !failWords);
      if (success) return { found: { user, pass }, tried };
    } catch { /* keep trying */ }
    if (opts.delayMs > 0) await new Promise((res2) => setTimeout(res2, opts.delayMs));
  }
  return { found: null, tried };
}
