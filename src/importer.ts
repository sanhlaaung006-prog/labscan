// Vulnerability-report import for Attack mode.
//
// Parses LabScope JSON/Markdown reports (and generic severity-tagged text)
// into normalized findings, then derives an attack plan: priority ports,
// artifact URLs to reverse-engineer, and prioritized strike steps.
export interface ImportedFinding {
  severity: string;
  section: string;
  title: string;
  detail: string;
}

export interface AttackPlan {
  ports: number[];
  artifactUrls: string[];
  steps: string[];
  failCount: number;
  warnCount: number;
}

function normSev(s: string): string {
  const u = s.trim().toUpperCase();
  return u === "WARNING" ? "WARN" : u;
}

const SEV_RE = "CRITICAL|FAIL|WARN|WARNING|HIGH|MEDIUM|INFO|PASS";

export function parseReportText(text: string): { target: string; findings: ImportedFinding[] } {
  let target = "";
  const findings: ImportedFinding[] = [];
  const t = text.trim();
  if (t.startsWith("{") || t.startsWith("[")) {
    try {
      const j = JSON.parse(t) as Record<string, unknown>;
      const root: Record<string, unknown> = Array.isArray(j)
        ? { findings: j }
        : (j.findings ? j : (((j.report as Record<string, unknown>)?.findings) ? (j.report as Record<string, unknown>) : j));
      const meta = (root.meta ?? {}) as Record<string, unknown>;
      target = String(root.target || meta.target || "");
      const arr = (root.findings ?? []) as Record<string, unknown>[];
      for (const f of arr) {
        findings.push({
          severity: normSev(String(f.severity || f.sev || f.level || "INFO")),
          section: String(f.section || f.category || ""),
          title: String(f.title || f.name || f.message || ""),
          detail: String(f.detail || f.description || ""),
        });
      }
    } catch { /* fall through to text parsing */ }
  }
  if (!findings.length) {
    let section = "";
    for (const raw of text.split(/\r?\n/)) {
      const line = raw.trim();
      if (!line) continue;
      const h = line.match(/^#{1,3}\s+(.*)$/);
      if (h) { section = h[1].trim(); continue; }
      const tm = line.match(/^- \*\*target\*\*:\s*(.+)$/i);
      if (tm) { target = tm[1].trim(); continue; }
      if (line.startsWith("|")) {
        const parts = line.split("|").map((x) => x.trim()).filter(Boolean);
        if (parts.length >= 2 && new RegExp(`^(${SEV_RE})$`, "i").test(parts[0])) {
          findings.push({
            severity: normSev(parts[0]),
            section: parts[1] || section,
            title: parts[2] || parts[1] || "",
            detail: parts[3] || "",
          });
          continue;
        }
      }
      const m = line.match(new RegExp(`\\*\\*\\[(${SEV_RE})\\]\\*\\*\\s*(.{2,220})`, "i"))
        || line.match(new RegExp(`^\\[(${SEV_RE})\\]\\s*(.{2,220})$`, "i"))
        || line.match(new RegExp(`\\b(${SEV_RE})\\b\\s*[-\\u2014:)]\\s*(.{2,220})$`, "i"));
      if (m) {
        const rest = m[2].trim();
        const dash = rest.indexOf(" \u2014 ");
        findings.push({
          severity: normSev(m[1]),
          section,
          title: (dash >= 0 ? rest.slice(0, dash) : rest).trim(),
          detail: (dash >= 0 ? rest.slice(dash + 3) : line.slice(0, 240)).trim(),
        });
      }
    }
  }
  if (!target) {
    const um = text.match(/https?:\/\/[^\s"'`)\]]+/);
    if (um) target = um[0];
  }
  return { target, findings: findings.filter((f) => f.title).slice(0, 200) };
}

const PLAN_RULES: { re: RegExp; step: string }[] = [
  { re: /\bredis\b/i, step: "Unauthenticated Redis exploitation checks" },
  { re: /elasticsearch|elastic\b|9200/i, step: "Unauthenticated Elasticsearch checks" },
  { re: /docker|2375|2376/i, step: "Unauthenticated Docker API checks" },
  { re: /\bftp\b|anonymous login/i, step: "FTP anonymous-login exploitation check" },
  { re: /memcached/i, step: "Memcached unauthenticated access check" },
  { re: /smtp|open relay/i, step: "SMTP open-relay exploitation check" },
  { re: /snmp|161\b/i, step: "SNMP public-community extraction" },
  { re: /zone transfer|axfr/i, step: "DNS zone-transfer (AXFR) exploitation check" },
  { re: /login|password|credential|default/i, step: "Lab/default credential attacks on discovered login forms" },
  { re: /wordpress|wp-json|xmlrpc/i, step: "WordPress chain: REST/XML-RPC enumeration + login surface" },
  { re: /\.env|\.git|secret|exposed|leak/i, step: "Re-verify and exploit leaked files/secrets" },
  { re: /\.apk|\.dex|\.jar|artifact|malware|sample/i, step: "Reverse-engineering triage of artifact samples" },
  { re: /sql injection|sqli|sql error/i, step: "SQL-injection active web probes" },
  { re: /tls|certificate|ssl\b/i, step: "TLS service probing on reported ports" },
  { re: /\brdp\b|3389|smb|445\b/i, step: "Legacy remote-service checks (RDP/SMB)" },
  { re: /redirect|traversal|ssti|crlf|xss|reflection/i, step: "Web exploit probes (redirect/traversal/SSTI/CRLF/reflection)" },
];

export function planAttack(findings: ImportedFinding[]): AttackPlan {
  const text = findings.map((f) => `${f.section} ${f.title} ${f.detail}`).join("\n");
  const ports = new Set<number>();
  for (const m of text.matchAll(/\bport\s+(\d{1,5})\b/gi)) {
    const p = parseInt(m[1], 10);
    if (p >= 1 && p <= 65535) ports.add(p);
  }
  for (const m of text.matchAll(/:\/\/(?:[^\s/:@]+@)?[^\s/:]+:(\d{1,5})\b/g)) {
    const p = parseInt(m[1], 10);
    if (p >= 1 && p <= 65535) ports.add(p);
  }
  const artifactUrls = [...new Set(
    [...text.matchAll(/https?:\/\/[^\s"'<>]+\.(?:apk|dex|jar|ipa)(?:\?[^\s"'<>]*)?/gi)].map((m) => m[0]),
  )].slice(0, 10);
  const steps = PLAN_RULES.filter((r) => r.re.test(text)).map((r) => r.step);
  if (artifactUrls.length && !steps.some((x) => x.includes("Reverse-engineering"))) {
    steps.push("Reverse-engineering triage of artifact samples");
  }
  return {
    ports: [...ports].sort((a, b) => a - b).slice(0, 50),
    artifactUrls,
    steps,
    failCount: findings.filter((f) => f.severity === "FAIL" || f.severity === "CRITICAL").length,
    warnCount: findings.filter((f) => f.severity === "WARN" || f.severity === "HIGH").length,
  };
}
