// SecretHunter — exposed credential and service-key discovery.
// Scans HTML, JavaScript bundles, source maps, public configuration
// files and accessible repositories for provider keys and connection
// strings across 16 groups: OpenAI, Anthropic, Google Gemini / Google
// Cloud, AWS, Azure, GitHub, GitLab, Stripe, Firebase, Supabase,
// Cloudflare, Slack, Twilio, SendGrid and database connection strings.
//
// Every candidate is format-validated (regex + plausibility checks) to
// keep false positives low. Values are redacted in all output; full
// values live only in memory and in redacted evidence. This module
// NEVER calls provider APIs with found keys — discovery only.

export interface SecretHit {
  provider: string;
  /** Matched value — kept in memory only, redacted everywhere else. */
  value: string;
  /** Redacted display form, e.g. "sk-…ab12". */
  redacted: string;
  /** Where it was found (URL or file label). */
  source: string;
  /** Short surrounding context, credential value redacted. */
  context: string;
  confidence: "high" | "medium";
}

interface Pattern {
  provider: string;
  regex: RegExp;
  confidence: "high" | "medium";
  /** Optional extra plausibility check on the raw match. */
  verify?: (m: string) => boolean;
}

const WORD = String.raw`[A-Za-z0-9_\-./+=]`;

const PATTERNS: Pattern[] = [
  { provider: "OpenAI API key", regex: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/g, confidence: "high",
    verify: (m) => !m.startsWith("sk-ant-") && !m.startsWith("sk_live_") && !m.startsWith("sk_test_") && /[0-9]/.test(m) && /[A-Za-z]/.test(m) },
  { provider: "Anthropic API key", regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g, confidence: "high" },
  { provider: "Google API key (Gemini / Firebase)", regex: /\bAIza[0-9A-Za-z_-]{35}\b/g, confidence: "high",
    verify: (m) => m.length === 39 },
  { provider: "AWS access key id", regex: /\b(?:A3T[A-Z0-9]|AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASCA)[A-Z0-9]{16}\b/g, confidence: "high" },
  { provider: "AWS secret access key", regex: /aws.{0,24}['"]([0-9a-zA-Z/+]{40})['"]/gi, confidence: "medium",
    verify: (m) => /[A-Za-z]/.test(m) && /[0-9+/]/.test(m) },
  { provider: "Azure connection string / client secret", regex: /(?:DefaultEndpointsProtocol=https?;AccountName=[^;"]+;AccountKey=[^;"]+|ClientSecret=[A-Za-z0-9~._-]{16,})/g, confidence: "high" },
  { provider: "Google Cloud service account", regex: /"type"\s*:\s*"service_account"[\s\S]{0,600}?"private_key"\s*:\s*"-----BEGIN (?:RSA )?PRIVATE KEY-----/g, confidence: "high" },
  { provider: "GitHub token", regex: /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,})\b/g, confidence: "high" },
  { provider: "GitLab token", regex: /\bglpat-[A-Za-z0-9_-]{20,}\b/g, confidence: "high" },
  { provider: "Stripe secret key", regex: /\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b/g, confidence: "high" },
  { provider: "Stripe test key", regex: /\b(?:sk|rk)_test_[0-9a-zA-Z]{16,}\b/g, confidence: "medium" },
  { provider: "Firebase / Google URLs", regex: /\bhttps:\/\/[a-z0-9-]+\.firebaseio\.com[^\s'"<>]*/gi, confidence: "medium" },
  { provider: "Supabase key", regex: /\b(?:sbp_[a-f0-9]{32,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g, confidence: "medium",
    verify: (m) => {
      if (m.startsWith("sbp_")) return true;
      try {
        const mid = JSON.parse(Buffer.from(m.split(".")[1], "base64url").toString());
        return JSON.stringify(mid).includes("supabase") || JSON.stringify(mid).includes("role");
      } catch {
        return false;
      }
    } },
  { provider: "Cloudflare API credential", regex: new RegExp(String.raw`(?:(?:cloudflare|cf)[^\n]{0,24}(?:api[_-]?key|token)[^\n]{0,8}[:=][^\n]{0,8}['"]?)([A-Za-z0-9_-]{28,})`, "gi"), confidence: "medium" },
  { provider: "Slack token", regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g, confidence: "high" },
  { provider: "Twilio API credential", regex: /\b(?:SK|AC)[0-9a-fA-F]{32}\b/g, confidence: "medium" },
  { provider: "SendGrid API key", regex: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, confidence: "high" },
  { provider: "Database connection string", regex: new RegExp(String.raw`\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|jdbc:[a-z0-9]+|sqlite(?:3)?|oracle)://[^\s'"<>\\]{6,}`, "gi"), confidence: "high" },
  { provider: "Generic bearer token", regex: /\b[Bb]earer\s+([A-Za-z0-9_\-.=]{24,})\b/g, confidence: "medium" },
];

export function redactSecret(v: string): string {
  if (v.length <= 8) return "…";
  return v.slice(0, 4) + "…" + v.slice(-4);
}

/** Scan free text for provider secrets. Deduplicates per provider+value. */
export function huntText(text: string, source: string, cap = 40): SecretHit[] {
  const hits: SecretHit[] = [];
  const seen = new Set<string>();
  for (const p of PATTERNS) {
    p.regex.lastIndex = 0;
    let m: RegExpExecArray | null;
    let perPattern = 0;
    while ((m = p.regex.exec(text)) !== null && perPattern < 8) {
      // For capture-group patterns the secret is group 1, else the whole match.
      const value = (m[1] ?? m[0]).trim();
      if (!value || value.length < 10) continue;
      if (p.verify && !p.verify(value)) continue;
      const key = p.provider + "|" + value;
      if (seen.has(key)) continue;
      seen.add(key);
      perPattern++;
      const idx = m.index;
      const ctxRaw = text.slice(Math.max(0, idx - 40), Math.min(text.length, idx + m[0].length + 40));
      const context = ctxRaw.replace(new RegExp(value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "g"), redactSecret(value)).replace(/\s+/g, " ").trim();
      if (hits.length >= cap) return hits;
      hits.push({ provider: p.provider, value, redacted: redactSecret(value), source, context, confidence: p.confidence });
    }
  }
  return hits;
}

// ---------------------------------------------------------------------------
// Source gathering: HTML, JS bundles, source maps, config files, repos
// ---------------------------------------------------------------------------

export const HUNTER_CONFIG_PATHS = [
  "/env.js", "/runtime-config.js", "/settings.js", "/config.json", "/app-config.json",
  "/package.json", "/composer.json", "/web.config", "/application.yml", "/.env",
  "/firebase-messaging-sw.js", "/asset-manifest.json",
];

export const HUNTER_REPO_PATHS = ["/.git/HEAD", "/.git/config", "/.svn/entries", "/.hg/hgrc", "/.DS_Store"];

export interface HuntReport {
  hits: SecretHit[];
  scanned: { source: string; bytes: number; kind: "html" | "js" | "map" | "config" | "repo" | "text" }[];
  notes: string[];
}

interface FetchLike {
  (url: string, headers?: Record<string, string>): Promise<{ status: number; body: string; headers: Record<string, string> }>;
}

const JS_HREF_RE = /<script[^>]+src\s*=\s*["']([^"']+)["']/gi;
const MAP_RE = /sourceMappingURL\s*=\s*([^\s*'"<>]+)/gi;

/**
 * Full hunt over a web target: page HTML (inline + linked JS), source
 * maps referenced by bundles, public config files and repo metadata.
 * Same-origin only; fetch budget keeps it time-boxed.
 */
export async function huntUrl(baseUrl: string, fetcher: FetchLike, opts: { maxBundles?: number } = {}): Promise<HuntReport> {
  const maxBundles = opts.maxBundles ?? 8;
  const report: HuntReport = { hits: [], scanned: [], notes: [] };
  const origin = (() => {
    try {
      return new URL(baseUrl).origin;
    } catch {
      return baseUrl.replace(/\/+$/, "");
    }
  })();

  const consume = (body: string, source: string, kind: HuntReport["scanned"][number]["kind"]) => {
    report.scanned.push({ source, bytes: body.length, kind });
    const hits = huntText(body, source);
    for (const h of hits) {
      if (!report.hits.some((x) => x.provider === h.provider && x.value === h.value && x.source === h.source)) report.hits.push(h);
    }
    return hits;
  };

  // 1. Page HTML (inline script contents are part of the HTML text)
  const page = await fetcher(baseUrl);
  if (page.status === 200 && page.body) {
    consume(page.body, baseUrl, "html");

    // 2. Linked JS bundles (same-origin, bounded)
    const bundles: string[] = [];
    let m: RegExpExecArray | null;
    JS_HREF_RE.lastIndex = 0;
    while ((m = JS_HREF_RE.exec(page.body)) !== null && bundles.length < maxBundles) {
      try {
        const abs = new URL(m[1], baseUrl).toString();
        if (abs.startsWith(origin) && !bundles.includes(abs)) bundles.push(abs);
      } catch {
        /* skip malformed */
      }
    }
    for (const b of bundles) {
      const res = await fetcher(b);
      if (res.status !== 200 || !res.body) continue;
      consume(res.body, b, "js");
      // 3. Source maps referenced by the bundle
      MAP_RE.lastIndex = 0;
      let maps = 0;
      while ((m = MAP_RE.exec(res.body)) !== null && maps < 3) {
        try {
          const mapUrl = new URL(m[1].replace(/^\/\//, "https://"), b).toString();
          if (!mapUrl.startsWith(origin)) continue;
          maps++;
          const mr = await fetcher(mapUrl);
          if (mr.status === 200 && mr.body) consume(mr.body, mapUrl, "map");
        } catch {
          /* skip */
        }
      }
    }
    if (bundles.length >= maxBundles) report.notes.push(`Bundle cap reached (${maxBundles}) — more scripts may exist.`);
  } else if (page.status) {
    report.notes.push(`Main page returned HTTP ${page.status}.`);
  }

  // 4. Public configuration files
  for (const p of HUNTER_CONFIG_PATHS) {
    const res = await fetcher(origin + p);
    if (res.status === 200 && res.body && res.body.length < 400_000) consume(res.body, origin + p, "config");
  }

  // 5. Accessible repository metadata
  for (const p of HUNTER_REPO_PATHS) {
    const res = await fetcher(origin + p);
    if (res.status === 200 && res.body && res.body.length < 64_000) consume(res.body, origin + p, "repo");
  }

  return report;
}

/** Render SecretHunter hits as report-ready lines (values redacted). */
export function describeHits(hits: SecretHit[]): string[] {
  return hits.map((h) => `${h.provider} in ${h.source} — ${h.redacted} (${h.confidence} confidence)`);
}
