import { promises as dns } from "node:dns";
import net from "node:net";
import { proxyFetch, getProxyUrl, dohResolve } from "./net";
import dgram from "node:dgram";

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


/** Proxy-aware resolvers: with anonymity on, DNS goes via DoH through the
 *  tunnel instead of leaking to the local resolver. Transport failures fall
 *  back to the system resolver; genuine NXDOMAIN (empty DoH answer) throws
 *  like dns.* does, so callers' try/catch flow is unchanged. */
async function resolve4Aware(host: string): Promise<string[]> {
  if (getProxyUrl()) {
    try {
      const r = (await dohResolve(host, "A")) as string[];
      if (r.length) return r;
      throw new Error("ENOTFOUND");
    } catch (e) {
      if ((e as Error)?.message === "ENOTFOUND") throw e;
    }
  }
  return dns.resolve4(host);
}

async function resolve6Aware(host: string): Promise<string[]> {
  if (getProxyUrl()) {
    try {
      const r = (await dohResolve(host, "AAAA")) as string[];
      if (r.length) return r;
      throw new Error("ENOTFOUND");
    } catch (e) {
      if ((e as Error)?.message === "ENOTFOUND") throw e;
    }
  }
  return dns.resolve6(host);
}

async function resolveNsAware(host: string): Promise<string[]> {
  if (getProxyUrl()) {
    try {
      const r = (await dohResolve(host, "NS")) as string[];
      if (r.length) return r;
      throw new Error("ENOTFOUND");
    } catch (e) {
      if ((e as Error)?.message === "ENOTFOUND") throw e;
    }
  }
  return dns.resolveNs(host);
}

export interface SubFound { host: string; ips: string[]; }

export async function bruteSubdomains(
  domain: string,
  words: string[],
  concurrency = 40,
): Promise<{ found: SubFound[]; wildcard: boolean; tried: number }> {
  let wildcard = false;
  try {
    const probe = `zz${Math.random().toString(36).slice(2, 10)}.${domain}`;
    await resolve4Aware(probe);
    wildcard = true;
  } catch { /* no wildcard */ }
  const found: SubFound[] = [];
  await mapLimit(words, concurrency, async (w) => {
    const host = `${w}.${domain}`;
    try {
      const ips = await resolve4Aware(host);
      if (ips.length) found.push({ host, ips });
      return;
    } catch { /* try v6 */ }
    try {
      const ips6 = await resolve6Aware(host);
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
    const res = await proxyFetch(url, {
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
  "phpinfo", "actuator/env", ".npmrc", ".gitignore", ".ssh", "authorized_keys", "id_ed25519",
  "terraform", "kubeconfig", "package.json", "composer", "actuator", "swagger", "openapi",
  "wp-json", "xmlrpc", "php.ini", "database.yml", "application.yml", "application.properties",
  ".sql", ".zip", ".tar.gz", ".pfx", ".p12", "private.pem", "BEGIN",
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
        res = await proxyFetch(loginUrl, {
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

// ---------------- multi-step follow-ups ----------------

async function fetchTextCapped(url: string, ms = 6000, cap = 65536): Promise<{ status: number; finalUrl: string; server: string; contentType: string; text: string } | null> {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), ms);
  try {
    const res = await proxyFetch(url, { headers: { "user-agent": UA }, signal: ctl.signal });
    const server = res.headers.get("server") ?? "";
    const contentType = res.headers.get("content-type") ?? "";
    const finalUrl = res.url || url;
    const status = res.status;
    let text = "";
    try {
      const reader = res.body?.getReader();
      if (reader) {
        const dec = new TextDecoder();
        while (text.length < cap) {
          const { done, value } = await reader.read();
          if (done) break;
          text += dec.decode(value, { stream: true });
          if (text.length >= cap) { try { await reader.cancel(); } catch { /* ignore */ } break; }
        }
      } else {
        text = (await res.text().catch(() => "")).slice(0, cap);
      }
    } catch { /* partial text is fine */ }
    return { status, finalUrl, server, contentType, text: text.slice(0, cap) };
  } catch {
    return null;
  } finally {
    clearTimeout(t);
  }
}

function inputAttrs(tag: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const m of tag.matchAll(/([a-zA-Z-]+)\s*=\s*"([^"]*)"|([a-zA-Z-]+)\s*=\s*'([^']*)'/g)) {
    const key = (m[1] ?? m[3] ?? "").toLowerCase();
    const val = m[2] ?? m[4] ?? "";
    if (key) out[key] = val;
  }
  return out;
}

/**
 * Multi-step: locate a login form (preferred URL first, then common login
 * paths) and learn its real field names + POST target from the HTML, so the
 * lab-login test uses the form as it actually is. Payloads are the
 * LOGIN_PATHS locations plus the page's own form fields.
 */
export interface LoginFormFound { url: string; userField: string; passField: string; }

export async function discoverLoginForm(
  baseUrl: string,
  preferredUrl?: string | null,
  extraPaths: string[] = [],
): Promise<LoginFormFound | null> {
  const candidates: string[] = [];
  const add = (u: string) => { if (u && !candidates.includes(u)) candidates.push(u); };
  if (preferredUrl) add(preferredUrl);
  for (const lp of extraPaths) add(baseUrl.replace(/\/+$/, "") + lp);
  for (const u of candidates) {
    const page = await fetchTextCapped(u, 6000, 200000);
    if (!page || page.status >= 500) continue;
    const html = page.text;
    for (const formMatch of html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
      const formAttrs = inputAttrs(formMatch[1]);
      const inner = formMatch[2];
      const inputs = [...inner.matchAll(/<input\b[^>]*>/gi)].map((m) => inputAttrs(m[0]));
      const pass = inputs.find((i) => (i.type ?? "").toLowerCase() === "password" && i.name);
      if (!pass) continue;
      const textInputs = inputs.filter((i) => {
        const ty = (i.type ?? "text").toLowerCase();
        return i.name && ty !== "password" && ty !== "submit" && ty !== "button" && ty !== "hidden" && ty !== "checkbox" && ty !== "radio";
      });
      const user =
        textInputs.find((i) => /user|email|login|account|name/i.test(i.name)) ??
        textInputs.find((i) => /email|text/i.test((i.type ?? "text").toLowerCase())) ??
        textInputs[0];
      let url = page.finalUrl;
      try { url = new URL(formAttrs.action || page.finalUrl, page.finalUrl).toString(); } catch { /* keep page url */ }
      return { url, userField: user?.name ?? "username", passField: pass.name };
    }
  }
  return null;
}

/** Multi-step: re-fetch path hits and inspect content for sensitive material. */
export interface VerifiedPath extends PathHit { note: string; }

export async function verifyPaths(base: string, hits: PathHit[], cap = 25): Promise<VerifiedPath[]> {
  const top = hits.slice(0, cap);
  const rest = hits.slice(cap).map((h) => ({ ...h, note: "" }));
  const verified = await mapLimit(top, 5, async (h): Promise<VerifiedPath> => {
    if (h.status !== 200) return { ...h, note: "" };
    const page = await fetchTextCapped(base.replace(/\/+$/, "") + h.path, 6000, 65536);
    if (!page) return { ...h, note: "" };
    const m = page.text.match(/(password|passwd|api[_-]?key|secret|access[_-]?key|private key|BEGIN [A-Z ]*PRIVATE KEY|connection string|stack trace|Traceback \(most recent call last\)|debug mode|Index of \/|parent directory)/i);
    const note = m ? `content looks sensitive (matched "${m[1]}", ${page.contentType || "unknown type"})` : "";
    return { ...h, note };
  });
  return [...verified, ...rest];
}

/** Multi-step: probe web service on each discovered subdomain. */
export interface SubFollow { host: string; url: string; status: number; title: string; server: string; }

export async function followUpSubdomains(hosts: string[], cap = 20): Promise<SubFollow[]> {
  const results = await mapLimit(hosts.slice(0, cap), 5, async (host): Promise<SubFollow | null> => {
    for (const scheme of ["https", "http"]) {
      const url = `${scheme}://${host}/`;
      const page = await fetchTextCapped(url, 6000, 65536);
      if (page && page.status < 500) {
        const tm = page.text.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
        const title = tm ? tm[1].replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim().slice(0, 80) : "";
        return { host, url: page.finalUrl, status: page.status, title, server: page.server };
      }
    }
    return null;
  });
  return results.filter((r): r is SubFollow => r !== null);
}

// ---------------- active service checks (Max + authorised, opt-in) ----------------

function sleep(ms: number): Promise<void> {
  return new Promise((res2) => setTimeout(res2, ms));
}

async function tcpTalk(host: string, port: number, writes: { delay: number; data: string }[]): Promise<string> {
  return new Promise((resolve) => {
    let buf = "";
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      try { sock.destroy(); } catch { /* ignore */ }
      resolve(buf);
    };
    const sock = net.createConnection({ host, port });
    sock.setTimeout(6000, finish);
    sock.on("error", finish);
    sock.on("close", finish);
    sock.on("data", (d) => { buf += d.toString(); if (buf.length > 8192) buf = buf.slice(0, 8192); });
    (async () => {
      for (const w of writes) {
        await sleep(w.delay);
        if (done) return;
        try { sock.write(w.data); } catch { finish(); return; }
      }
      // brief settle window for the final reply
      await sleep(700);
      finish();
    })().catch(finish);
  });
}

/** FTP anonymous-login probe: benign, standard authorised-audit check. */
export async function checkFtpAnonymous(host: string, port = 21): Promise<{ found: boolean; detail: string }> {
  const buf = await tcpTalk(host, port, [
    { delay: 500, data: "USER anonymous\r\n" },
    { delay: 600, data: "PASS lab@lab.local\r\n" },
  ]);
  if (/^230/m.test(buf)) return { found: true, detail: "server accepted anonymous login (230)" };
  if (/530|500|421/.test(buf)) return { found: false, detail: "anonymous login refused" };
  return { found: false, detail: buf ? `unexpected reply: ${buf.replace(/\s+/g, " ").slice(0, 80)}` : "no FTP dialogue (port closed/filed)" };
}

/** Redis unauthenticated check: PING answered without AUTH. */
export async function checkRedisNoAuth(host: string, port = 6379): Promise<{ found: boolean; detail: string }> {
  const buf = await tcpTalk(host, port, [{ delay: 300, data: "PING\r\n" }]);
  if (/\+PONG/.test(buf)) return { found: true, detail: "PING answered +PONG without authentication" };
  if (/NOAUTH|ERR .*auth/i.test(buf)) return { found: false, detail: "server requires authentication (NOAUTH)" };
  return { found: false, detail: buf ? `unexpected reply: ${buf.replace(/\s+/g, " ").slice(0, 80)}` : "no reply to PING" };
}

/** Elasticsearch unauthenticated HTTP check. */
export async function checkElasticNoAuth(host: string, port = 9200): Promise<{ found: boolean; detail: string }> {
  try {
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), 5000);
    let res: Response;
    try {
      res = await proxyFetch(`http://${host}:${port}/`, { headers: { "user-agent": UA }, signal: ctl.signal });
    } finally { clearTimeout(t); }
    const text = await res.text().catch(() => "");
    if (res.status === 200 && /"cluster_name"|"tagline"\s*:\s*"You Know, for Search"/i.test(text)) {
      return { found: true, detail: "cluster info readable without credentials (HTTP 200)" };
    }
    if (res.status === 401 || res.status === 403) return { found: false, detail: `authentication required (HTTP ${res.status})` };
    return { found: false, detail: `HTTP ${res.status}` };
  } catch (e) {
    return { found: false, detail: `no HTTP response (${String((e as Error)?.message ?? e).slice(0, 60)})` };
  }
}

/** SMTP open-relay probe: can this server relay mail to an external address? */
export async function checkSmtpOpenRelay(host: string, port = 25): Promise<{ found: boolean; detail: string }> {
  const buf = await tcpTalk(host, port, [
    { delay: 500, data: "EHLO lab.local\r\n" },
    { delay: 600, data: "MAIL FROM:<lab@lab.local>\r\n" },
    { delay: 600, data: "RCPT TO:<external@example.com>\r\n" },
    { delay: 300, data: "RSET\r\nQUIT\r\n" },
  ]);
  const accepts = (buf.match(/^250[ -]/gm) ?? []).length;
  if (/^220 /m.test(buf) && accepts >= 3 && !/^5\d\d[ -]/m.test(buf)) {
    return { found: true, detail: "server accepted an external recipient (250) — open relay risk" };
  }
  if (/^220 /m.test(buf)) return { found: false, detail: "external recipient refused" };
  return { found: false, detail: buf ? `no SMTP dialogue: ${buf.replace(/\s+/g, " ").slice(0, 80)}` : "no SMTP response" };
}

/** Memcached unauthenticated stats probe (TCP mode). */
export async function checkMemcached(host: string, port = 11211): Promise<{ found: boolean; detail: string }> {
  const buf = await tcpTalk(host, port, [{ delay: 300, data: "stats\r\n" }]);
  if (/STAT (pid|version|uptime|pointer_size)/.test(buf)) {
    return { found: true, detail: "stats readable without authentication" };
  }
  return { found: false, detail: buf ? "no stats reply (auth required or not memcached)" : "no response" };
}

/** Docker remote API unauthenticated check (tcp/2375). */
export async function checkDockerApi(host: string, port = 2375): Promise<{ found: boolean; detail: string }> {
  try {
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), 5000);
    let res: Response;
    try {
      res = await proxyFetch(`http://${host}:${port}/version`, { headers: { "user-agent": UA }, signal: ctl.signal });
    } finally { clearTimeout(t); }
    const text = await res.text().catch(() => "");
    if (res.status === 200 && /"ApiVersion"|"Version"/.test(text)) {
      return { found: true, detail: "Docker API /version readable without auth — remote code execution risk" };
    }
    return { found: false, detail: `HTTP ${res.status}${res.status === 401 || res.status === 403 ? " (auth required)" : ""}` };
  } catch (e) {
    return { found: false, detail: `no response (${String((e as Error)?.message ?? e).slice(0, 60)})` };
  }
}

/** FTP credential check for hacker-mode reuse: 230 = accepted. */
export async function checkFtpLogin(host: string, port: number, pairs: Creds[], maxAttempts = 6): Promise<{ found: boolean; detail: string; pair?: Creds }> {
  const list = pairs.filter((c) => c.user && c.pass).slice(0, Math.max(1, maxAttempts));
  for (const c of list) {
    const buf = await tcpTalk(host, port, [
      { delay: 400, data: `USER ${c.user}\r\n` },
      { delay: 500, data: `PASS ${c.pass}\r\n` },
    ]);
    if (/^230/m.test(buf)) return { found: true, detail: `FTP login accepted for ${c.user} (230)`, pair: c };
  }
  return { found: false, detail: `no working FTP credentials (${list.length} tried)` };
}

/** Redis AUTH check with candidate passwords from the credential vault. */
export async function checkRedisAuth(host: string, port: number, passwords: string[], maxAttempts = 6): Promise<{ found: boolean; detail: string; password?: string }> {
  const list = [...new Set(passwords.filter((pw) => pw && !/[\s\r\n]/.test(pw)))].slice(0, Math.max(1, maxAttempts));
  for (const pw of list) {
    const buf = await tcpTalk(host, port, [
      { delay: 300, data: `AUTH ${pw}\r\n` },
      { delay: 400, data: "PING\r\n" },
    ]);
    if (/\+OK/.test(buf) && /\+PONG/.test(buf)) return { found: true, detail: "Redis AUTH accepted a vault password \u2014 PING answered +PONG", password: pw };
  }
  return { found: false, detail: `no working Redis password (${list.length} tried)` };
}

/** SMTP AUTH LOGIN check with lab pairs (235 = accepted). */
export async function checkSmtpLogin(host: string, port: number, pairs: Creds[], maxAttempts = 4): Promise<{ found: boolean; detail: string; pair?: Creds }> {
  const list = pairs.filter((c) => c.user && c.pass).slice(0, Math.max(1, maxAttempts));
  for (const c of list) {
    const buf = await tcpTalk(host, port, [
      { delay: 400, data: "EHLO lab.local\r\n" },
      { delay: 500, data: "AUTH LOGIN\r\n" },
      { delay: 400, data: `${Buffer.from(c.user).toString("base64")}\r\n` },
      { delay: 400, data: `${Buffer.from(c.pass).toString("base64")}\r\n` },
    ]);
    if (/^235/m.test(buf)) return { found: true, detail: `SMTP AUTH accepted for ${c.user} (235)`, pair: c };
  }
  return { found: false, detail: `SMTP AUTH refused (${list.length} tried)` };
}

/**
 * DNS zone-transfer (AXFR) probe: hand-built DNS packet (type 252) over UDP
 * to the domain's authoritative NS. Large zones normally need TCP, so a
 * truncated answer (TC bit) also counts as transfer permitted.
 */
export async function checkZoneTransfer(domain: string): Promise<{ found: boolean; detail: string }> {
  try {
    const nss = await resolveNsAware(domain);
    if (!nss.length) return { found: false, detail: "no NS records" };
    const nsHost = nss[0].replace(/\.$/, "");
    let server = nsHost;
    try {
      const ips = await resolve4Aware(nsHost);
      if (ips.length) server = ips[0];
    } catch { /* fall back to hostname */ }
    const labels = domain.replace(/\.$/, "").split(".").filter(Boolean)
      .map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l, "utf8")]));
    const header = Buffer.alloc(12);
    header.writeUInt16BE(Math.floor(Math.random() * 65535), 0);
    header.writeUInt16BE(0x0100, 2);
    header.writeUInt16BE(1, 4);
    const tail = Buffer.from([0x00, 0x00, 0xfc, 0x00, 0x01]); // AXFR, IN
    const packet = Buffer.concat([header, ...labels, tail]);
    return await new Promise<{ found: boolean; detail: string }>((resolve) => {
      const sock = dgram.createSocket("udp4");
      let done = false;
      const finish = (found: boolean, detail: string) => {
        if (done) return;
        done = true;
        try { sock.close(); } catch { /* ignore */ }
        resolve({ found, detail });
      };
      const timer = setTimeout(() => finish(false, `no AXFR answer from ${nsHost}`), 4000);
      sock.on("error", () => { clearTimeout(timer); finish(false, `AXFR unreachable at ${nsHost}`); });
      sock.on("message", (msg) => {
        clearTimeout(timer);
        if (msg.length < 12) return finish(false, "malformed DNS response");
        const flags = msg.readUInt16BE(2);
        const ancount = msg.readUInt16BE(6);
        const rcode = flags & 0x000f;
        const truncated = (flags & 0x0200) !== 0;
        if (rcode !== 0) return finish(false, `AXFR refused by ${nsHost} (rcode ${rcode})`);
        if (ancount > 1 || truncated) {
          return finish(true, `zone transfer permitted by ${nsHost}: ${ancount} answer record(s)${truncated ? ", truncated (TCP would continue)" : ""}`);
        }
        return finish(false, `AXFR returned no records from ${nsHost}`);
      });
      sock.bind(0, () => {
        try { sock.send(packet, 53, server); } catch { clearTimeout(timer); finish(false, "AXFR send failed"); }
      });
    });
  } catch (e) {
    return { found: false, detail: `AXFR check failed (${String((e as Error)?.message ?? e).slice(0, 80)})` };
  }
}

