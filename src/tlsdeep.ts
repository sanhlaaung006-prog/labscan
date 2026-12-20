// ---------------------------------------------------------------------------
// TLS protocol matrix — does the server still accept deprecated TLS 1.0/1.1?
// Handshake attempts per version (bounded, one handshake each). The seam is
// injectable for tests; default uses node:tls with explicit version bounds.
// ---------------------------------------------------------------------------

import * as engine from "./engine";

export interface VersionProbe {
  (host: string, port: number, servername: string, version: "TLSv1" | "TLSv1.1" | "TLSv1.2" | "TLSv1.3", timeoutMs: number): Promise<boolean>;
}

export interface TlsDeepCtx {
  target: string;
  host?: string;
  servername?: string;
  port?: number;
  authorised: boolean;
  effort: number;
  versionProbe?: VersionProbe;
}

function hostOf(ctx: TlsDeepCtx): string {
  return (ctx.host ?? ctx.target).replace(/^\[|\]$/g, "").split(":")[0] || ctx.target;
}

function defaultProbe(host: string, port: number, servername: string, version: "TLSv1" | "TLSv1.1" | "TLSv1.2" | "TLSv1.3", timeoutMs: number): Promise<boolean> {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const tls = require("node:tls") as typeof import("node:tls");
  return new Promise((resolve) => {
    let settled = false;
    const done = (v: boolean) => { if (!settled) { settled = true; try { sock.destroy(); } catch { /* noop */ } resolve(v); } };
    const sock = tls.connect({
      host, port, servername,
      rejectUnauthorized: false,
      minVersion: version,
      maxVersion: version,
      timeout: timeoutMs,
    }, () => done(true));
    sock.on("error", () => done(false));
    sock.on("timeout", () => done(false));
    setTimeout(() => done(false), timeoutMs + 400);
  });
}

const protocolMatrix: engine.CheckSpec<TlsDeepCtx> = {
  id: "tls.protocol-matrix",
  category: "TLS protocol matrix",
  title: "TLS protocol versions",
  async run(ctx) {
    const host = hostOf(ctx);
    const probe = ctx.versionProbe ?? defaultProbe;
    const versions: ("TLSv1" | "TLSv1.1" | "TLSv1.2" | "TLSv1.3")[] = ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"];
    const supported: Record<string, boolean> = {};
    for (const v of versions) supported[v] = await probe(host, ctx.port ?? 443, ctx.servername ?? host, v, 3500);
    const out: engine.CheckResult[] = [];
    const deprecated = (["TLSv1", "TLSv1.1"] as const).filter((v) => supported[v]);
    const modern = (["TLSv1.2", "TLSv1.3"] as const).filter((v) => supported[v]);
    if (deprecated.length) {
      out.push({ sev: "WARN", title: "Deprecated TLS accepted", detail: `${deprecated.join(" and ")} still negotiated — POODLE/BEAST-class attacks and PCI-DSS failures` });
    } else {
      out.push({ sev: "PASS", title: "Deprecated TLS accepted", detail: "TLS 1.0/1.1 handshakes refused" });
    }
    out.push({
      sev: "INFO",
      title: "TLS protocol versions",
      detail: `matrix: ${versions.map((v) => `${v}=${supported[v] ? "yes" : "no"}`).join(" · ")}${modern.length === 0 ? " — no modern TLS (broken or non-TLS service)" : ""}`,
    });
    return out;
  },
};

export const TLSDEEP_CHECKS: engine.CheckSpec<TlsDeepCtx>[] = [protocolMatrix];

export async function runTlsDeep(
  ctx: TlsDeepCtx,
  opts: { onResult?: (r: engine.CheckResult & { checkId: string; category: string }) => void } = {},
): Promise<engine.RunOutcome> {
  const outcome = await engine.runChecks(TLSDEEP_CHECKS, ctx, {
    authorised: ctx.authorised, concurrency: 1, engineName: "tlsdeep",
  });
  if (opts.onResult) for (const r of outcome.results) opts.onResult(r);
  return outcome;
}
