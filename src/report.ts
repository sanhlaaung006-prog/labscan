export type Sev = "PASS" | "WARN" | "FAIL" | "INFO";

import type { AnalystReport } from "./aianalyst";

export interface Finding {
  sev: Sev;
  section: string;
  title: string;
  detail: string;
}

const COLORS: Record<Sev, string> = {
  PASS: "\x1b[32m",
  WARN: "\x1b[33m",
  FAIL: "\x1b[31m",
  INFO: "\x1b[90m",
};
const RESET = "\x1b[0m";
const BOLD = "\x1b[1m";
const CYAN = "\x1b[36m";

export class Report {
  header = "";
  /** Plain-language summary sentences ("In plain words"), built by the scanner. */
  summary: string[] = [];
  findings: Finding[] = [];
  /** LLM researcher reply (keyless endpoint coordination), when enabled. */
  researcherText = "";
  analyst?: AnalystReport;
  researcherEndpoint = "";
  researcherMs = 0;
  /** Effective LLM mode for the run (auto resolved): lead | coordinate | scan. */
  researcherMode = "";
  /** Full hacker mode outcome (credential reuse cracked surfaces). */
  hackerCracked = false;
  hackerDetail = "";

  add(sev: Sev, section: string, title: string, detail = ""): void {
    this.findings.push({ sev, section, title, detail });
  }
  info(section: string, title: string, detail = ""): void { this.add("INFO", section, title, detail); }
  pass(section: string, title: string, detail = ""): void { this.add("PASS", section, title, detail); }
  warn(section: string, title: string, detail = ""): void { this.add("WARN", section, title, detail); }
  fail(section: string, title: string, detail = ""): void { this.add("FAIL", section, title, detail); }

  counts(): Record<Sev, number> {
    const c: Record<Sev, number> = { PASS: 0, WARN: 0, FAIL: 0, INFO: 0 };
    for (const f of this.findings) c[f.sev]++;
    return c;
  }

  private grouped(): { order: string[]; by: Map<string, Finding[]> } {
    const order: string[] = [];
    const by = new Map<string, Finding[]>();
    for (const f of this.findings) {
      if (!by.has(f.section)) { by.set(f.section, []); order.push(f.section); }
      by.get(f.section)!.push(f);
    }
    return { order, by };
  }

  toText(color = false): string {
    const out: string[] = [];
    if (this.header) out.push(this.header, "");
    if (this.summary.length) {
      out.push(color ? `${BOLD}== Smart analysis (in plain words) ==${RESET}` : "== Smart analysis (in plain words) ==");
      for (const s of this.summary) out.push(`- ${s}`);
      out.push("");
    }
    const { order, by } = this.grouped();
    for (const s of order) {
      out.push(color ? `${BOLD}${CYAN}== ${s} ==${RESET}` : `== ${s} ==`);
      for (const f of by.get(s)!) {
        const tag = color ? `${COLORS[f.sev]}[${f.sev}]${RESET}` : `[${f.sev}]`;
        out.push(`${tag} ${f.title}${f.detail ? " — " + f.detail : ""}`);
      }
      out.push("");
    }
    const c = this.counts();
    out.push(color ? `${BOLD}== Summary ==${RESET}` : "== Summary ==");
    out.push(`Findings: ${c.PASS} pass · ${c.WARN} warn · ${c.FAIL} fail · ${c.INFO} info`);
    out.push("Severity guide: FAIL = critical and exploitable — fix first · WARN = not directly exploitable alone, but you must change these security settings (attackers chain warnings) · PASS (green) = safe, check passed · INFO = observation/context");
    out.push("LabScope — authorised lab/CTF testing only. Verify findings before acting.");
    return out.join("\n");
  }

  toJSON(meta: Record<string, string | number | boolean>): string {
    return JSON.stringify({ meta, summary: this.summary, counts: this.counts(), findings: this.findings }, null, 2);
  }

  toMarkdown(meta: Record<string, string | number | boolean>): string {
    const lines: string[] = ["# LabScope report", ""];
    for (const [k, v] of Object.entries(meta)) lines.push(`- **${k}**: ${v}`);
    lines.push("");
    if (this.summary.length) {
      lines.push("## Smart analysis (in plain words)", "");
      for (const s of this.summary) lines.push(`- ${s}`);
      lines.push("");
    }
    const { order, by } = this.grouped();
    for (const s of order) {
      lines.push(`## ${s}`, "");
      for (const f of by.get(s)!) {
        lines.push(`- **[${f.sev}]** ${f.title}${f.detail ? " — " + f.detail : ""}`);
      }
      lines.push("");
    }
    const c = this.counts();
    lines.push("## Summary", "", `Findings: ${c.PASS} pass · ${c.WARN} warn · ${c.FAIL} fail · ${c.INFO} info`, "");
    lines.push("## Severity guide", "",
      "- **FAIL** (red) — critical: a confirmed weakness that is exploitable now. Fix first.",
      "- **WARN** (amber) — not directly exploitable on its own, but you must change these security settings; attackers chain warnings into breaches.",
      "- **PASS** (green) — safe: the check passed, no action needed.",
      "- **INFO** (grey) — observation/context only.", "");
    lines.push("_LabScope — authorised lab/CTF testing only._");
    return lines.join("\n");
  }
}
