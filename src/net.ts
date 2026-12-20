import { promises as dns } from "node:dns";
import net from "node:net";
import tls from "node:tls";
import type { Sev } from "./report";

export function isIp(h: string): boolean {
  return net.isIP(h) !== 0;
}

async function safe<T>(p: Promise<T>, fallback: T): Promise<T> {
  try { return await p; } catch { return fallback; }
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
  const [a, aaaa, cname, mx, ns, txt, ptr] = await Promise.all([
    safe(dns.resolve4(host), [] as string[]),
    safe(dns.resolve6(host), [] as string[]),
    safe(dns.resolveCname(host), [] as string[]),
    safe(dns.resolveMx(host), [] as { exchange: string; priority: number }[]),
    safe(dns.resolveNs(host), [] as string[]),
    safe(dns.resolveTxt(host), [] as string[][]),
    safe(dns.reverse(host), [] as string[]),
  ]);
  return { a, aaaa, cname, mx, ns, txt, ptr };
}

export async function lookupAll(host: string): Promise<string[]> {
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

function probePlain(ip: string, port: number, timeoutMs: number): Promise<PortResult | null> {
  return new Promise((resolve) => {
    let settled = false;
    const s = net.createConnection({ host: ip, port });
    const finish = (v: PortResult | null) => {
      if (settled) return;
      settled = true;
      try { s.destroy(); } catch { /* ignore */ }
      resolve(v);
    };
    const connectTimer = setTimeout(() => finish(null), timeoutMs);
    s.once("error", () => { clearTimeout(connectTimer); finish(null); });
    s.once("connect", () => {
      clearTimeout(connectTimer);
      const chunks: Buffer[] = [];
      let total = 0;
      const grab = () => finish({ port, service: serviceName(port), banner: cleanBanner(chunks) });
      const grabTimer = setTimeout(grab, 1200);
      if (WEB_PORTS.has(port)) s.write("GET / HTTP/1.0\r\nHost: x\r\n\r\n");
      s.on("data", (d: Buffer) => {
        chunks.push(d);
        total += d.length;
        if (total > 512) { clearTimeout(grabTimer); grab(); }
      });
      s.once("close", () => { clearTimeout(grabTimer); grab(); });
    });
  });
}

function probeTls(ip: string, port: number, timeoutMs: number): Promise<PortResult | null> {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (v: PortResult | null) => { if (!settled) { settled = true; resolve(v); } };
    const s = tls.connect({ host: ip, port, rejectUnauthorized: false, timeout: timeoutMs }, () => {
      const cipher = s.getCipher();
      finish({ port, service: serviceName(port), banner: `TLS ${s.getProtocol() ?? ""} ${cipher?.name ?? ""}`.trim() });
      try { s.destroy(); } catch { /* ignore */ }
    });
    s.once("error", () => {
      // TCP connect test: distinguish closed from "accepts but TLS fails".
      const raw = net.createConnection({ host: ip, port });
      const killRaw = () => { try { raw.destroy(); } catch { /* ignore */ } };
      const t = setTimeout(() => { killRaw(); finish(null); }, timeoutMs);
      raw.once("connect", () => {
        clearTimeout(t); killRaw();
        finish({ port, service: serviceName(port), banner: "accepts TCP but TLS handshake failed (filtered or non-TLS service)" });
      });
      raw.once("error", () => { clearTimeout(t); finish(null); });
    });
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
  return new Promise((resolve) => {
    let settled = false;
    const done = (v: TlsInfo | null) => { if (!settled) { settled = true; resolve(v); } };
    const s = tls.connect({ host, port, rejectUnauthorized: false, servername: host, timeout: 8000 }, () => {
      const cert = s.getPeerCertificate(true) as unknown as Record<string, unknown>;
      const issuerObj = cert.issuer as Record<string, string> | undefined;
      const issuer = issuerObj
        ? Object.entries(issuerObj).map(([k, v]) => `${k}=${v}`).join(", ")
        : "";
      done({
        protocol: s.getProtocol() ?? "?",
        cipher: s.getCipher()?.name ?? "?",
        authorized: s.authorized,
        authError: String((s as unknown as { authorizationError?: unknown }).authorizationError ?? ""),
        subjectaltname: String(cert.subjectaltname ?? ""),
        issuer,
        validFrom: String(cert.valid_from ?? ""),
        validTo: String(cert.valid_to ?? ""),
        fingerprint256: String(cert.fingerprint256 ?? ""),
      });
      try { s.destroy(); } catch { /* ignore */ }
    });
    s.once("error", () => { try { s.destroy(); } catch { /* ignore */ } done(null); });
  });
}

// ---------------- WHOIS ----------------

const TLD_SERVERS: Record<string, string> = {
  com: "whois.verisign-grs.com", net: "whois.verisign-grs.com", org: "whois.pir.org",
  io: "whois.nic.io", co: "whois.nic.co", me: "whois.nic.me", ai: "whois.nic.ai",
  app: "whois.nic.google", dev: "whois.nic.google", xyz: "whois.nic.xyz", so: "whois.nic.so",
};

function whoisQuery(server: string, q: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const s = net.createConnection({ host: server, port: 43 });
    const chunks: Buffer[] = [];
    let total = 0;
    const timer = setTimeout(() => { try { s.destroy(); } catch { /* ignore */ } reject(new Error("timeout")); }, 8000);
    s.once("connect", () => s.write(q + "\r\n"));
    s.on("data", (d: Buffer) => { chunks.push(d); total += d.length; if (total > 65536) s.destroy(); });
    s.once("error", (e) => { clearTimeout(timer); reject(e); });
    s.once("close", () => { clearTimeout(timer); resolve(Buffer.concat(chunks).toString("utf8")); });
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
