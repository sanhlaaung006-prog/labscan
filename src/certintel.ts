// ---------------------------------------------------------------------------
// Certificate intelligence (WSTG-INFO-05/CRYPTO) — peer certificate validity,
// key strength, signature algorithm, issuer and SAN-derived hostname recon.
// Uses a TLS handshake with verification disabled (assessment of the cert
// itself); the seam is injectable for tests.
// ---------------------------------------------------------------------------

import * as engine from "./engine";

export interface PeerCert {
  subject: string;
  issuer: string;
  validFrom: string;
  validTo: string;
  subjectaltname?: string;
  bits?: number;
  sigAlg?: string;
  fingerprint256?: string;
}

export interface TlsProbe {
  (host: string, port: number, servername: string, timeoutMs: number): Promise<PeerCert | null>;
}

export interface CertCtx {
  target: string;
  host?: string;
  servername?: string;
  port?: number;
  authorised: boolean;
  effort: number;
  tlsProbe?: TlsProbe;
}

function hostOf(ctx: CertCtx): string {
  return (ctx.host ?? ctx.target).replace(/^\[|\]$/g, "").split(":")[0] || ctx.target;
}

function defaultTls(host: string, port: number, servername: string, timeoutMs: number): Promise<PeerCert | null> {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const tls = require("node:tls") as typeof import("node:tls");
  return new Promise((resolve) => {
    let settled = false;
    const done = (v: PeerCert | null) => { if (!settled) { settled = true; try { sock.destroy(); } catch { /* noop */ } resolve(v); } };
    const sock = tls.connect({ host, port, servername, rejectUnauthorized: false, timeout: timeoutMs }, () => {
      const c = sock.getPeerCertificate();
      if (!c || !c.subject) { done(null); return; }
      const extra = c as unknown as { sigalgs?: string; sigAlg?: string };
      done({
        subject: String(c.subject.CN ?? ""),
        issuer: String(c.issuer?.CN ?? ""),
        validFrom: String(c.valid_from ?? ""),
        validTo: String(c.valid_to ?? ""),
        subjectaltname: String(c.subjectaltname ?? ""),
        bits: typeof c.bits === "number" ? c.bits : undefined,
        sigAlg: String(extra.sigalgs ?? extra.sigAlg ?? "") || undefined,
        fingerprint256: String(c.fingerprint256 ?? "") || undefined,
      });
    });
    sock.on("error", () => done(null));
    sock.on("timeout", () => done(null));
    setTimeout(() => done(null), timeoutMs + 500);
  });
}

const certValidity: engine.CheckSpec<CertCtx> = {
  id: "cert.validity",
  category: "Certificate intelligence",
  title: "Certificate validity",
  async run(ctx) {
    const host = hostOf(ctx);
    const probe = ctx.tlsProbe ?? defaultTls;
    const cert = await probe(host, ctx.port ?? 443, ctx.servername ?? host, 5000);
    if (!cert) return [{ sev: "INFO", title: "Certificate validity", detail: "no TLS certificate obtained (plain-HTTP service or handshake refused)" }];
    const out: engine.CheckResult[] = [];
    const from = Date.parse(cert.validFrom), to = Date.parse(cert.validTo);
    const now = Date.now();
    if (!Number.isNaN(to)) {
      if (to < now) out.push({ sev: "FAIL", title: "Certificate validity", detail: `certificate EXPIRED on ${cert.validTo} — browsers block the site, attackers MITM freely` });
      else if (to - now < 30 * 86400_000) out.push({ sev: "WARN", title: "Certificate validity", detail: `certificate expires ${cert.validTo} (under 30 days)` });
      else out.push({ sev: "PASS", title: "Certificate validity", detail: `valid ${cert.validFrom} → ${cert.validTo}` });
    } else {
      out.push({ sev: "WARN", title: "Certificate validity", detail: "certificate validity dates unreadable" });
    }
    void from;
    const weak: string[] = [];
    if (/^$/.test(cert.subject) && /^$/.test(cert.issuer)) weak.push("self-issued");
    if (cert.subject && cert.issuer && cert.subject === cert.issuer) weak.push("self-signed");
    if (cert.bits && cert.bits < 2048) weak.push(`weak key (${cert.bits} bits)`);
    if (cert.sigAlg && /sha1|md5/i.test(cert.sigAlg)) weak.push(`weak signature (${cert.sigAlg})`);
    if (weak.length) out.push({ sev: "WARN", title: "Certificate trust", detail: weak.join("; ") });
    else out.push({ sev: "PASS", title: "Certificate trust", detail: `issued by ${cert.issuer || "unknown CA"}${cert.bits ? `, ${cert.bits}-bit key` : ""}` });
    return out;
  },
};

const certSanRecon: engine.CheckSpec<CertCtx> = {
  id: "cert.san-recon",
  category: "Certificate intelligence",
  title: "SAN hostname recon",
  async run(ctx) {
    const host = hostOf(ctx);
    const probe = ctx.tlsProbe ?? defaultTls;
    const cert = await probe(host, ctx.port ?? 443, ctx.servername ?? host, 5000);
    if (!cert || !cert.subjectaltname) return [{ sev: "INFO", title: "SAN hostname recon", detail: "no Subject Alternative Names to mine" }];
    const names = cert.subjectaltname.split(",").map((s) => s.trim().replace(/^DNS:/i, "").trim()).filter(Boolean);
    const hostnames = names.filter((n) => !/^\d+\.\d+\.\d+\.\d+$|:/.test(n));
    const wildcards = hostnames.filter((n) => n.startsWith("*."));
    const apex = host.replace(/^www\./, "");
    const related = hostnames.filter((n) => n !== host && (n.endsWith("." + apex) || n === apex));
    const out: engine.CheckResult[] = [{
      sev: "INFO",
      title: "SAN hostname recon",
      detail: `${hostnames.length} name(s) in the certificate${related.length ? ` — related hosts to test: ${[...new Set(related)].slice(0, 6).join(", ")}` : ""}${wildcards.length ? ` (${wildcards.length} wildcard)` : ""}`,
    }];
    return out;
  },
};

export const CERTINTEL_CHECKS: engine.CheckSpec<CertCtx>[] = [certValidity, certSanRecon];

export async function runCertIntel(
  ctx: CertCtx,
  opts: { onResult?: (r: engine.CheckResult & { checkId: string; category: string }) => void } = {},
): Promise<engine.RunOutcome> {
  const outcome = await engine.runChecks(CERTINTEL_CHECKS, ctx, {
    authorised: ctx.authorised, concurrency: 1, engineName: "certintel",
  });
  if (opts.onResult) for (const r of outcome.results) opts.onResult(r);
  return outcome;
}
