import { promises as dns } from "node:dns";
import net from "node:net";
import tls from "node:tls";
import http from "node:http";
import https from "node:https";
import type { Sev } from "./report";

export function isIp(h: string): boolean {
  return net.isIP(h) !== 0;
}

async function safe<T>(p: Promise<T>, fallback: T): Promise<T> {
  try { return await p; } catch { return fallback; }
}


// ---------------- proxy / anonymity layer ----------------
// All TCP traffic (port probes, banners, TLS, WHOIS) and all HTTP fetches
// (via proxyFetch) route through the configured proxy when one is set, so
// the target sees the proxy/Tor exit node instead of this device's IP.

interface ProxyCfg { protocol: string; host: string; port: number; user: string; pass: string; }
let currentProxy: ProxyCfg | null = null;

export function setProxy(url: string | null): boolean {
  if (!url) { currentProxy = null; return true; }
  try {
    const u = new URL(url);
    const proto = u.protocol.replace(":", "").toLowerCase();
    if (!["socks5", "socks5h", "http", "https"].includes(proto)) return false;
    if (!u.hostname) return false;
    const port = u.port ? parseInt(u.port, 10) : proto.startsWith("socks") ? 1080 : 8080;
    currentProxy = {
      protocol: proto, host: u.hostname, port,
      user: decodeURIComponent(u.username ?? ""), pass: decodeURIComponent(u.password ?? ""),
    };
    return true;
  } catch { return false; }
}
export function getProxyUrl(): string | null {
  return currentProxy ? `${currentProxy.protocol}://${currentProxy.host}:${currentProxy.port}` : null;
}
export function maskedProxyUrl(): string {
  if (!currentProxy) return "none";
  const auth = currentProxy.user ? "***@" : "";
  return `${currentProxy.protocol}://${auth}${currentProxy.host}:${currentProxy.port}`;
}

// Per-socket leftover bytes carried between proxy-handshake stages.
// (Plain unshift()+re-listen LOSES bytes: removing the last 'data' listener
// auto-pauses the socket, so unshifted data is never re-emitted to the next
// reader. A WeakMap leftover avoids that entirely.)
const sockLeftovers = new WeakMap<net.Socket, Buffer>();

function takeLeftover(sock: net.Socket): Buffer {
  const b = sockLeftovers.get(sock);
  if (b) sockLeftovers.delete(sock);
  return b ?? Buffer.alloc(0);
}

function stashLeftover(sock: net.Socket, b: Buffer): void {
  if (b.length) sockLeftovers.set(sock, Buffer.from(b));
  else sockLeftovers.delete(sock);
}

/** Deliver any handshake leftover (the target's first bytes) to the next consumer. */
function handoffLeftover(sock: net.Socket): void {
  const left = takeLeftover(sock);
  if (!left.length) return;
  try { sock.unshift(left); } catch { /* ignore */ }
  try { sock.resume(); } catch { /* ignore */ }
}

function readExact(sock: net.Socket, n: number, timeoutMs = 8000): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    let buf: Buffer = takeLeftover(sock);
    let done = false;
    const cleanup = () => {
      clearTimeout(timer);
      sock.off("data", onData);
      sock.off("error", onErr);
      sock.off("close", onErr);
    };
    const tryResolve = () => {
      if (done || buf.length < n) return;
      done = true;
      cleanup();
      const out = Buffer.from(buf.subarray(0, n));
      stashLeftover(sock, buf.subarray(n));
      resolve(out);
    };
    const onData = (d: Buffer) => {
      buf = buf.length ? Buffer.concat([buf, d]) : d;
      tryResolve();
    };
    const onErr = (e?: Error) => {
      if (done) return;
      done = true;
      cleanup();
      reject(e ?? new Error("socket closed during proxy handshake"));
    };
    const timer = setTimeout(() => onErr(new Error("proxy handshake timeout")), timeoutMs);
    sock.on("data", onData);
    sock.on("error", onErr);
    sock.on("close", onErr);
    sock.resume();
    tryResolve();
  });
}

function readUntil(sock: net.Socket, marker: string, timeoutMs = 8000): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    let buf: Buffer = takeLeftover(sock);
    let done = false;
    const cleanup = () => {
      clearTimeout(timer);
      sock.off("data", onData);
      sock.off("error", onErr);
      sock.off("close", onErr);
    };
    const tryResolve = () => {
      if (done) return;
      const idx = buf.indexOf(marker);
      if (idx < 0) return;
      done = true;
      cleanup();
      const out = Buffer.from(buf.subarray(0, idx + marker.length));
      stashLeftover(sock, buf.subarray(idx + marker.length));
      resolve(out);
    };
    const onData = (d: Buffer) => {
      buf = buf.length ? Buffer.concat([buf, d]) : d;
      tryResolve();
    };
    const onErr = (e?: Error) => {
      if (done) return;
      done = true;
      cleanup();
      reject(e ?? new Error("socket closed during proxy handshake"));
    };
    const timer = setTimeout(() => onErr(new Error("proxy handshake timeout")), timeoutMs);
    sock.on("data", onData);
    sock.on("error", onErr);
    sock.on("close", onErr);
    sock.resume();
    tryResolve();
  });
}

function waitConnected(sock: net.Socket): Promise<void> {
  return new Promise((resolve, reject) => {
    sock.once("connect", () => resolve());
    sock.once("error", (e) => reject(e));
  });
}

/**
 * Open a TCP connection to host:port, via the configured SOCKS5 or HTTP
 * CONNECT proxy when one is set, otherwise direct. Resolves with a socket
 * ready to use (any pipelined target bytes already received are pushed
 * back with unshift so banner readers see them).
 */
export async function connectViaProxy(host: string, port: number): Promise<net.Socket> {
  const px = currentProxy;
  if (!px) return net.connect({ host, port });
  const targetHost = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
  const sock = net.connect({ host: px.host, port: px.port });
  try {
    await waitConnected(sock);
    if (px.protocol.startsWith("socks")) {
      const methods = px.user ? [0, 2] : [0];
      sock.write(Buffer.from([5, methods.length, ...methods]));
      const greet = await readExact(sock, 2);
      if (greet[0] !== 5) throw new Error("not a SOCKS5 proxy");
      if (greet[1] === 2) {
        const u = Buffer.from(px.user, "utf8");
        const pw = Buffer.from(px.pass, "utf8");
        sock.write(Buffer.concat([Buffer.from([1, u.length]), u, Buffer.from([pw.length]), pw]));
        const auth = await readExact(sock, 2);
        if (auth[1] !== 0) throw new Error("SOCKS5 authentication failed");
      } else if (greet[1] !== 0) {
        throw new Error("SOCKS5: no acceptable auth method");
      }
      let head: Buffer;
      let addr: Buffer;
      if (net.isIP(targetHost) === 4) {
        head = Buffer.from([5, 1, 0, 1]);
        addr = Buffer.from(targetHost.split(".").map((x) => parseInt(x, 10)));
      } else {
        const nameBuf = Buffer.from(targetHost, "utf8");
        if (nameBuf.length > 255) throw new Error("hostname too long for SOCKS5");
        head = Buffer.from([5, 1, 0, 3, nameBuf.length]);
        addr = nameBuf;
      }
      const portBuf = Buffer.alloc(2);
      portBuf.writeUInt16BE(port, 0);
      sock.write(Buffer.concat([head, addr, portBuf]));
      const reply = await readExact(sock, 4);
      if (reply[1] !== 0) throw new Error(`SOCKS5 connect failed (code ${reply[1]})`);
      const atyp = reply[3];
      if (atyp === 1) await readExact(sock, 6);
      else if (atyp === 4) await readExact(sock, 18);
      else if (atyp === 3) {
        const l = await readExact(sock, 1);
        await readExact(sock, l[0] + 2);
      } else throw new Error("SOCKS5 bad reply address type");
      handoffLeftover(sock);
      return sock;
    }
    // HTTP CONNECT proxy
    const authLine = px.user
      ? "Proxy-Authorization: Basic " + Buffer.from(px.user + ":" + px.pass, "utf8").toString("base64") + "\r\n"
      : "";
    sock.write("CONNECT " + targetHost + ":" + port + " HTTP/1.1\r\nHost: " + targetHost + ":" + port + "\r\n" + authLine + "Proxy-Connection: Keep-Alive\r\n\r\n");
    const headBuf = await readUntil(sock, "\r\n\r\n");
    const statusLine = headBuf.toString("latin1").split("\r\n")[0] ?? "";
    if (!statusLine.includes(" 200 ")) throw new Error("HTTP proxy CONNECT failed: " + (statusLine || "no response"));
    handoffLeftover(sock);
    return sock;
  } catch (e) {
    try { sock.destroy(); } catch { /* ignore */ }
    throw e;
  }
}

/**
 * fetch() replacement that honours the configured proxy. Without a proxy it
 * is exactly global fetch. With one, the request is tunnelled (SOCKS5 or
 * HTTP CONNECT + TLS) so the HTTP traffic also exits via the proxy. Only
 * string bodies are needed by LabScope callers, so that is what is handled.
 */
// Politeness gap + User-Agent policy (settings-driven; applied to every request).
let minRequestGapMs = 0;
let lastRequestAt = 0;
let defaultUserAgent = "LabScope/16 (research scanner; authorised testing only)";

export function setRequestGap(ms: number): void {
  minRequestGapMs = Math.max(0, Math.min(5000, Math.round(ms) || 0));
}
export function requestGap(): number { return minRequestGapMs; }
export function setUserAgent(ua: string): void {
  const v = String(ua || "").trim().slice(0, 200);
  defaultUserAgent = v || "LabScope/16 (research scanner; authorised testing only)";
}
export function userAgent(): string { return defaultUserAgent; }

export async function proxyFetch(input: string | URL, init: RequestInit = {}): Promise<Response> {
  if (minRequestGapMs > 0) {
    const wait = lastRequestAt + minRequestGapMs - Date.now();
    if (wait > 0) await new Promise((r) => setTimeout(r, wait));
    lastRequestAt = Date.now();
  }
  const headers = new Headers((init.headers ?? {}) as never);
  if (!headers.has("user-agent")) headers.set("user-agent", defaultUserAgent);
  init = { ...init, headers };
  if (!currentProxy) return fetch(input as string, init);
  let url = input instanceof URL ? input : new URL(String(input));
  let method = (init.method ?? "GET").toUpperCase();
  let body: string | undefined = init.body == null ? undefined : String(init.body as string);
  for (let redirects = 0; ; redirects++) {
    const res = await proxyFetchOnce(url, method, body, init);
    const loc = res.headers.get("location") ?? "";
    const isRedirect = [301, 302, 303, 307, 308].includes(res.status) && !!loc;
    if (!isRedirect || init.redirect === "manual") return res;
    if (init.redirect === "error") throw new Error("unexpected redirect");
    if (redirects > 10) throw new Error("too many redirects");
    try { (res.body as unknown as { cancel?: () => Promise<void> } | null)?.cancel?.(); } catch { /* ignore */ }
    const next = new URL(loc, url);
    if (res.status === 303 || ((res.status === 301 || res.status === 302) && method === "POST")) {
      method = "GET";
      body = undefined;
    }
    url = next;
  }
}

async function proxyFetchOnce(url: URL, method: string, body: string | undefined, init: RequestInit): Promise<Response> {
  const isHttps = url.protocol === "https:";
  const port = url.port ? parseInt(url.port, 10) : isHttps ? 443 : 80;
  const raw = await connectViaProxy(url.hostname, port);
  let socket: net.Socket | tls.TLSSocket = raw;
  if (isHttps) {
    socket = await new Promise<tls.TLSSocket>((resolve, reject) => {
      const ts = tls.connect({ socket: raw, servername: url.hostname, rejectUnauthorized: false });
      const to = setTimeout(() => reject(new Error("TLS handshake timeout")), 10000);
      ts.once("secureConnect", () => { clearTimeout(to); resolve(ts); });
      ts.once("error", (e) => { clearTimeout(to); reject(e); });
    });
  }
  const headers: Record<string, string> = {};
  const ih = init.headers as unknown as Record<string, string> | string[][] | { forEach?: (cb: (v: string, k: string) => void) => void } | undefined;
  if (ih) {
    if (typeof (ih as { forEach?: unknown }).forEach === "function") {
      (ih as { forEach: (cb: (v: string, k: string) => void) => void }).forEach((v, k) => { headers[k] = v; });
    } else if (Array.isArray(ih)) {
      for (const pair of ih as string[][]) headers[String(pair[0])] = String(pair[1]);
    } else {
      Object.assign(headers, ih as Record<string, string>);
    }
  }
  if (body != null && !Object.keys(headers).some((k) => k.toLowerCase() === "content-length")) {
    headers["content-length"] = String(Buffer.byteLength(body));
  }
  const req = (isHttps ? https : http).request({
    protocol: url.protocol,
    hostname: url.hostname,
    port,
    path: (url.pathname || "/") + url.search,
    method,
    headers,
    agent: false,
    createConnection: () => socket,
  } as unknown as http.RequestOptions);
  if (init.signal) {
    const sig = init.signal as AbortSignal;
    if (sig.aborted) { try { req.destroy(new Error("aborted")); } catch { /* ignore */ } }
    else sig.addEventListener("abort", () => { try { req.destroy(new Error("aborted")); } catch { /* ignore */ } });
  }
  const incoming = await new Promise<http.IncomingMessage>((resolve, reject) => {
    req.once("response", resolve);
    req.once("error", reject);
    if (body != null) req.write(body);
    req.end();
  });
  const hdrs = new Headers();
  const rawH = incoming.rawHeaders ?? [];
  for (let i = 0; i + 1 < rawH.length; i += 2) {
    const k = rawH[i].toLowerCase();
    const v = rawH[i + 1];
    if (k === "set-cookie") hdrs.append(k, v);
    else hdrs.set(k, v);
  }
  const bodyAny = incoming as unknown as { cancel?: () => Promise<void> };
  bodyAny.cancel = async () => { try { incoming.destroy(); } catch { /* ignore */ } };
  const status = incoming.statusCode ?? 0;
  const shim: Record<string, unknown> = {
    status,
    ok: status >= 200 && status < 300,
    url: url.toString(),
    headers: hdrs,
    body: incoming,
    redirected: false,
    text: async () => {
      const chunks: Buffer[] = [];
      for await (const c of incoming) chunks.push(c as Buffer);
      return Buffer.concat(chunks).toString("utf8");
    },
    json: async () => JSON.parse(await (shim.text as () => Promise<string>)()),
    arrayBuffer: async () => {
      const chunks: Buffer[] = [];
      for await (const c of incoming) chunks.push(c as Buffer);
      const b = Buffer.concat(chunks);
      return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
    },
  };
  return shim as unknown as Response;
}


// ---------------- DNS-over-HTTPS (used when a proxy is active) ----------------

const DOH_TYPE_CODES: Record<string, number> = { A: 1, NS: 2, CNAME: 5, PTR: 12, MX: 15, TXT: 16, AAAA: 28 };

let dohOverride = "";

/** Set the DoH endpoint from config/settings (env LABSCAN_DOH_URL still wins). */
export function setDohUrl(u: string): void {
  dohOverride = (u || "").trim();
}

function dohBase(): string {
  return (process.env.LABSCAN_DOH_URL || dohOverride || "https://dns.google/resolve").replace(/\/+$/, "");
}

/**
 * Resolve via DNS-over-HTTPS through the proxy tunnel (proxyFetch), so DNS
 * queries do not leak to the local resolver while anonymity mode is on.
 * Throws on transport/parse failure; callers fall back to the system resolver.
 */
export async function dohResolve(
  host: string,
  type: "A" | "AAAA" | "CNAME" | "MX" | "NS" | "TXT" | "PTR",
): Promise<string[] | { exchange: string; priority: number }[] | string[][]> {
  const base = dohBase();
  const sep = base.includes("?") ? (base.endsWith("?") || base.endsWith("&") ? "" : "&") : "?";
  const url = `${base}${sep}name=${encodeURIComponent(host)}&type=${type}`;
  const res = await proxyFetch(url, { headers: { accept: "application/dns-json" } });
  if (!res.ok) throw new Error(`DoH HTTP ${res.status}`);
  const j = (await res.json()) as { Status?: number; Answer?: { type: number; data: string }[] };
  if (typeof j.Status === "number" && j.Status !== 0 && !j.Answer) throw new Error(`DoH status ${j.Status}`);
  const code = DOH_TYPE_CODES[type];
  const rows = (j.Answer ?? []).filter((a) => a.type === code).map((a) => a.data);
  const clean = (v: string) => v.trim().replace(/\.$/, "");
  if (type === "MX") {
    return rows.map((d) => {
      const m = d.trim().match(/^(\d+)\s+(.+)$/);
      return m ? { exchange: clean(m[2]), priority: parseInt(m[1], 10) } : { exchange: clean(d), priority: 0 };
    });
  }
  if (type === "TXT") {
    return rows.map((d) => {
      const segs = [...d.matchAll(/"([^"]*)"/g)].map((m) => m[1]);
      return segs.length ? segs : [d.trim()];
    });
  }
  return rows.map(clean);
}

async function dohOr<T>(p: Promise<T> | null, fallback: () => Promise<T>): Promise<T> {
  if (p) {
    try { return await p; } catch { /* fall through to system resolver */ }
  }
  return fallback();
}

export interface DnsInfo {
  a: string[];
  aaaa: string[];
  cname: string[];
  mx: { exchange: string; priority: number }[];
  ns: string[];
  txt: string[][];
  ptr: string[];
}

export async function resolveAll(host: string): Promise<DnsInfo> {
  const via = !!getProxyUrl();
  const ptrName = net.isIP(host) === 4 ? `${host.split(".").reverse().join(".")}.in-addr.arpa` : null;
  const [a, aaaa, cname, mx, ns, txt, ptr] = await Promise.all([
    dohOr<string[]>(via ? (dohResolve(host, "A") as Promise<string[]>) : null, () => safe(dns.resolve4(host), [] as string[])),
    dohOr<string[]>(via ? (dohResolve(host, "AAAA") as Promise<string[]>) : null, () => safe(dns.resolve6(host), [] as string[])),
    dohOr<string[]>(via ? (dohResolve(host, "CNAME") as Promise<string[]>) : null, () => safe(dns.resolveCname(host), [] as string[])),
    dohOr<{ exchange: string; priority: number }[]>(via ? (dohResolve(host, "MX") as Promise<{ exchange: string; priority: number }[]>) : null, () => safe(dns.resolveMx(host), [] as { exchange: string; priority: number }[])),
    dohOr<string[]>(via ? (dohResolve(host, "NS") as Promise<string[]>) : null, () => safe(dns.resolveNs(host), [] as string[])),
    dohOr<string[][]>(via ? (dohResolve(host, "TXT") as Promise<string[][]>) : null, () => safe(dns.resolveTxt(host), [] as string[][])),
    dohOr<string[]>(via && ptrName ? (dohResolve(ptrName, "PTR") as Promise<string[]>) : null, () => safe(dns.reverse(host), [] as string[])),
  ]);
  return { a, aaaa, cname, mx, ns, txt, ptr };
}

export async function lookupAll(host: string): Promise<string[]> {
  if (getProxyUrl()) {
    try {
      const [a, aaaa] = await Promise.all([
        dohResolve(host, "A").catch(() => [] as string[]),
        dohResolve(host, "AAAA").catch(() => [] as string[]),
      ]);
      const out = [...new Set([...(a as string[]), ...(aaaa as string[])])];
      if (out.length) return out;
    } catch { /* fall through to system lookup */ }
  }
  try {
    const rows = await dns.lookup(host, { all: true });
    return rows.map((r) => r.address);
  } catch {
    return [];
  }
}

// ---------------- ports ----------------

export interface PortResult {
  port: number;
  service: string;
  banner: string;
}

export const TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 6379, 8080, 8443, 9000, 27017, 3128, 8000, 8888];
export const EXTRA_PORTS = [81, 88, 111, 135, 139, 389, 465, 548, 554, 631, 873, 1080, 1099, 119, 1433, 1521, 1883, 2049, 2121, 2375, 2376, 3000, 3268, 4369, 4443, 4848, 5000, 5001, 5060, 5432, 5985, 5986, 6000, 6443, 7001, 7070, 7443, 8009, 8081, 8086, 8089, 8181, 8280, 8500, 8833, 8880, 9001, 9080, 9100, 9200, 9300, 10000, 10443, 11211, 15672, 27018, 28017, 61616, 8200, 8501, 9091, 12000, 16080, 18080, 50070, 49152];

const SERVICES: Record<number, string> = {
  21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
  143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S", 1723: "PPTP",
  3306: "MySQL", 3389: "RDP", 5900: "VNC", 6379: "Redis", 8080: "HTTP-alt",
  8443: "HTTPS-alt", 9000: "HTTP-alt", 27017: "MongoDB", 3128: "HTTP-proxy",
  8000: "HTTP-alt", 8888: "HTTP-alt", 5432: "PostgreSQL", 9200: "Elasticsearch",
  2375: "Docker (unauth?)", 2376: "Docker TLS", 11211: "memcached",
  15672: "RabbitMQ mgmt", 61616: "ActiveMQ", 8086: "InfluxDB", 8500: "Consul",
  7001: "WebLogic", 9090: "Prometheus?", 3000: "Grafana/app", 5000: "app/registry",
};
export function serviceName(p: number): string {
  return SERVICES[p] ?? "";
}

const TLS_PORTS = new Set([443, 8443, 993, 995]);
const WEB_PORTS = new Set([80, 8080, 8000, 8888, 3128, 9000, 81, 8081, 8086, 8181, 8880, 9080, 18080]);

export function severityForPort(p: number): Sev {
  switch (p) {
    case 23: return "FAIL";
    case 21: case 3306: case 6379: case 27017: case 3389: case 5900: case 445: case 1723:
    case 2375: case 9200: case 11211:
      return "WARN";
    default: return "INFO";
  }
}

export function severityNote(p: number): string {
  switch (p) {
    case 23: return "cleartext remote login — disable";
    case 21: return "cleartext FTP — prefer SFTP/FTPS";
    case 3306: return "database exposed — bind localhost/VPN only";
    case 6379: return "Redis — require AUTH + non-public bind";
    case 27017: return "MongoDB — require auth + non-public bind";
    case 3389: return "RDP exposed — restrict source IPs";
    case 5900: return "VNC — tunnel or disable";
    case 445: return "SMB exposed — restrict source IPs";
    case 1723: return "PPTP is cryptographically broken — migrate";
    case 2375: return "Docker daemon unauthenticated — critical if real";
    case 9200: return "Elasticsearch exposed — lock down";
    case 11211: return "memcached exposed — UDP amp risk, restrict";
    default: return "";
  }
}

function cleanBanner(chunks: Buffer[]): string {
  const s = Buffer.concat(chunks).toString("utf8").replace(/\s+/g, " ").trim();
  return s.length > 100 ? s.slice(0, 100) : s;
}


async function probePlain(ip: string, port: number, timeoutMs: number): Promise<PortResult | null> {
  let s: net.Socket;
  try {
    s = await connectViaProxy(ip, port);
  } catch {
    return null;
  }
  void timeoutMs;
  return new Promise((resolve) => {
    let settled = false;
    const finish = (v: PortResult | null) => {
      if (settled) return;
      settled = true;
      try { s.destroy(); } catch { /* ignore */ }
      resolve(v);
    };
    const chunks: Buffer[] = [];
    const grab = () => finish({ port, service: serviceName(port), banner: cleanBanner(chunks) });
    const grabTimer = setTimeout(grab, 1200);
    if (WEB_PORTS.has(port)) { try { s.write("GET / HTTP/1.0\r\nHost: x\r\n\r\n"); } catch { /* ignore */ } }
    s.on("data", (d: Buffer) => {
      chunks.push(d);
      const total = chunks.reduce((a, c) => a + c.length, 0);
      if (total > 512) { clearTimeout(grabTimer); grab(); }
    });
    try { s.resume(); } catch { /* ignore */ }
    s.once("error", () => { clearTimeout(grabTimer); finish(null); });
    s.once("close", () => { clearTimeout(grabTimer); grab(); });
  });
}


async function probeTls(ip: string, port: number, timeoutMs: number): Promise<PortResult | null> {
  void timeoutMs;
  let rawSock: net.Socket;
  try {
    rawSock = await connectViaProxy(ip, port);
  } catch {
    return null;
  }
  return new Promise((resolve) => {
    let settled = false;
    const finish = (v: PortResult | null) => {
      if (settled) return;
      settled = true;
      resolve(v);
    };
    const s = tls.connect({
      socket: rawSock,
      servername: net.isIP(ip) ? undefined : ip,
      rejectUnauthorized: false,
    }, () => {
      const cipher = s.getCipher();
      finish({ port, service: serviceName(port), banner: "TLS " + (s.getProtocol() ?? "") + " " + (cipher?.name ?? "") });
      try { s.destroy(); } catch { /* ignore */ }
    });
    // after a successful TCP tunnel, a TLS error means something answered
    s.once("error", () => finish({ port, service: serviceName(port), banner: "accepts TCP but TLS handshake failed (filtered or non-TLS service)" }));
  });
}

export async function scanPorts(ip: string, ports: number[], timeoutMs = 900, concurrency = 48): Promise<PortResult[]> {
  const out: PortResult[] = [];
  let idx = 0;
  async function worker(): Promise<void> {
    while (idx < ports.length) {
      const p = ports[idx++];
      const r = TLS_PORTS.has(p) ? await probeTls(ip, p, timeoutMs) : await probePlain(ip, p, timeoutMs);
      if (r) out.push(r);
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, ports.length) }, () => worker()));
  out.sort((a, b) => a.port - b.port);
  return out;
}

// ---------------- TLS info ----------------

export interface TlsInfo {
  protocol: string;
  cipher: string;
  authorized: boolean;
  authError: string;
  subjectaltname: string;
  issuer: string;
  validFrom: string;
  validTo: string;
  fingerprint256: string;
}


export async function tlsInfo(host: string, port: number): Promise<TlsInfo | null> {
  try {
    let s: tls.TLSSocket;
    if (currentProxy) {
      const rawSock = await connectViaProxy(host, port);
      s = await new Promise<tls.TLSSocket>((resolve, reject) => {
        const ts = tls.connect({ socket: rawSock, servername: net.isIP(host) ? undefined : host, rejectUnauthorized: false });
        const to = setTimeout(() => reject(new Error("TLS timeout")), 8000);
        ts.once("secureConnect", () => { clearTimeout(to); resolve(ts); });
        ts.once("error", (e) => { clearTimeout(to); reject(e); });
      });
    } else {
      s = await new Promise<tls.TLSSocket>((resolve, reject) => {
        const ts = tls.connect({ host, port, rejectUnauthorized: false, servername: host, timeout: 8000 }, () => resolve(ts));
        ts.once("error", (e) => { try { ts.destroy(); } catch { /* ignore */ } reject(e); });
      });
    }
    const cert = s.getPeerCertificate(true) as unknown as Record<string, unknown>;
    const issuerObj = cert.issuer as Record<string, string> | undefined;
    const issuer = issuerObj
      ? Object.entries(issuerObj).map(([k, v]) => `${k}=${v}`).join(", ")
      : "";
    const info: TlsInfo = {
      protocol: s.getProtocol() ?? "?",
      cipher: s.getCipher()?.name ?? "?",
      authorized: s.authorized,
      authError: String((s as unknown as { authorizationError?: unknown }).authorizationError ?? ""),
      subjectaltname: String(cert.subjectaltname ?? ""),
      issuer,
      validFrom: String(cert.valid_from ?? ""),
      validTo: String(cert.valid_to ?? ""),
      fingerprint256: String(cert.fingerprint256 ?? ""),
    };
    try { s.destroy(); } catch { /* ignore */ }
    return info;
  } catch {
    return null;
  }
}

// ---------------- WHOIS ----------------

const TLD_SERVERS: Record<string, string> = {
  com: "whois.verisign-grs.com", net: "whois.verisign-grs.com", org: "whois.pir.org",
  io: "whois.nic.io", co: "whois.nic.co", me: "whois.nic.me", ai: "whois.nic.ai",
  app: "whois.nic.google", dev: "whois.nic.google", xyz: "whois.nic.xyz", so: "whois.nic.so",
};


async function whoisQuery(server: string, q: string): Promise<string> {
  const s = await connectViaProxy(server, 43);
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    const timer = setTimeout(() => { try { s.destroy(); } catch { /* ignore */ } reject(new Error("timeout")); }, 8000);
    s.on("data", (d: Buffer) => { chunks.push(d); total += d.length; if (total > 65536) { try { s.destroy(); } catch { /* ignore */ } } });
    try { s.resume(); } catch { /* ignore */ }
    s.once("error", (e) => { clearTimeout(timer); reject(e); });
    s.once("close", () => { clearTimeout(timer); resolve(Buffer.concat(chunks).toString("utf8")); });
    try { s.write(q + "\r\n"); } catch (e) { clearTimeout(timer); reject(e as Error); }
  });
}

function findRefer(text: string): string | null {
  for (const line of text.split(/\r?\n/)) {
    const l = line.trim();
    const low = l.toLowerCase();
    let v: string | null = null;
    if (low.startsWith("refer:")) v = l.slice(l.indexOf(":") + 1).trim();
    else if (low.startsWith("registrar whois server:")) v = l.slice(l.indexOf(":") + 1).trim();
    else if (low.startsWith("referralserver:")) v = l.slice(l.indexOf(":") + 1).trim().replace("whois://", "");
    if (v && !v.includes(" ")) return v;
  }
  return null;
}

const WHOIS_KEYS = ["domain name:", "registrar:", "registrar whois server:", "whois server:",
  "updated date:", "creation date:", "created:", "updated:", "expiry date:", "expires on:",
  "expires:", "registrant organization:", "registrant name:", "orgname:", "org-name:",
  "netname:", "organization:", "cidr:", "status:"];

function extractWhois(text: string): string[] {
  const out: string[] = [];
  let statuses = 0;
  for (const line of text.split(/\r?\n/)) {
    const l = line.trim();
    if (l.startsWith("%") || l.startsWith("#") || l.startsWith(">>>")) continue;
    const low = l.toLowerCase();
    for (const k of WHOIS_KEYS) {
      if (low.startsWith(k)) {
        if (k === "status:" && ++statuses > 2) break;
        out.push(l.length > 130 ? l.slice(0, 130) + "..." : l);
        break;
      }
    }
    if (out.length >= 14) break;
  }
  return out;
}

export async function whoisLookup(host: string): Promise<string[]> {
  try {
    let server: string;
    if (net.isIP(host) === 4) server = "whois.arin.net";
    else {
      const tld = host.includes(".") ? host.slice(host.lastIndexOf(".") + 1).toLowerCase() : "";
      server = TLD_SERVERS[tld] ?? "whois.iana.org";
    }
    let text = await whoisQuery(server, host);
    const refer = findRefer(text);
    if (refer && refer.toLowerCase() !== server.toLowerCase()) {
      const t2 = await whoisQuery(refer, host).catch(() => "");
      if (t2.length > 20) text = t2;
    }
    return extractWhois(text);
  } catch {
    return [];
  }
}
