// Execution architecture — shared substrate for the v15 offensive
// engines (web exploit, API attacks, SecretHunter, cloud audit, payload
// lab, AI analyst). Provides:
//   * a check registry (modular plugin architecture: each module
//     registers independent checks; engines never import each other)
//   * a bounded-concurrency runner with per-check timing and isolation
//     (one failing check can never sink the run)
//   * execution profiles (fast / balanced / deep) derived from effort
//   * a detailed execution log (ring buffer + optional JSONL file)
//   * evidence collection: request/response pairs saved to disk as
//     reproducible test cases (exact bytes needed to replay the finding)
//   * authorised-target configuration: an allowlist that, when set,
//     gates every mutating engine to listed targets
// Never stores secrets in evidence: request headers/bodies pass through
// redactEvidence() before being written.

import { appendFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

export type Sev = "PASS" | "WARN" | "FAIL" | "INFO";

export interface CheckResult {
  sev: Sev;
  title: string;
  detail: string;
  /** Optional evidence id linking to the evidence store. */
  evidenceId?: string;
}

export interface CheckSpec<Ctx = unknown> {
  /** Stable id, e.g. "web.xss.reflected". */
  id: string;
  /** Category used for grouping in reports, e.g. "Active web exploitation". */
  category: string;
  /** Human title. */
  title: string;
  /** True when the check mutates target state (POST/PUT/upload…). */
  mutating?: boolean;
  run(ctx: Ctx): Promise<CheckResult[]>;
}

export type ProfileName = "fast" | "balanced" | "deep";

export function profileForEffort(effort: number): ProfileName {
  if (effort < 1.5) return "fast";
  if (effort < 2.5) return "balanced";
  return "deep";
}

// ---------------------------------------------------------------------------
// Execution log
// ---------------------------------------------------------------------------

export interface ExecLogEntry {
  ts: number;
  engine: string;
  checkId: string;
  ms: number;
  outcome: "ok" | "error" | "skipped";
  detail: string;
}

const LOG_CAP = 500;
const execLog: ExecLogEntry[] = [];

export function logExec(entry: ExecLogEntry): void {
  execLog.push(entry);
  if (execLog.length > LOG_CAP) execLog.splice(0, execLog.length - LOG_CAP);
  const path = process.env.LABSCAN_EXECLOG;
  if (path) {
    try {
      appendFileSync(path, JSON.stringify(entry) + "\n");
    } catch {
      /* logging is best-effort */
    }
  }
}

export function getExecLog(): ExecLogEntry[] {
  return execLog.slice();
}

// ---------------------------------------------------------------------------
// Evidence store + reproducible test cases
// ---------------------------------------------------------------------------

export interface ReproRequest {
  method: string;
  url: string;
  headers: Record<string, string>;
  body?: string;
}

export interface ReproResponse {
  status: number;
  headers: Record<string, string>;
  bodyExcerpt: string;
}

export interface EvidenceRecord {
  id: string;
  ts: number;
  engine: string;
  checkId: string;
  target: string;
  severity: Sev;
  summary: string;
  request?: ReproRequest;
  response?: ReproResponse;
  /** Human steps to reproduce this finding manually. */
  steps: string[];
  /** What a correct target should do instead. */
  expectation: string;
}

const SECRET_HEADER_KEYS = new Set(["authorization", "cookie", "set-cookie", "proxy-authorization", "x-api-key", "x-auth-token"]);

/** Redact credential-like values from a header map (keys normalised). */
export function redactHeaders(hs: Record<string, string> | undefined): Record<string, string> {
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(hs || {})) {
    headers[k.toLowerCase()] = SECRET_HEADER_KEYS.has(k.toLowerCase()) ? "[redacted]" : String(v).slice(0, 400);
  }
  return headers;
}

/** Redact credential-like values before anything touches disk. */
export function redactEvidence(req: ReproRequest): ReproRequest {
  const headers = redactHeaders(req.headers);
  let body = req.body;
  if (body && body.length > 2000) body = body.slice(0, 2000) + "…[truncated]";
  if (body && /(pass(word)?|secret|token|api[-_]?key)\s*[:=]/i.test(body)) body = "[redacted — credential-like content]";
  return { method: req.method, url: req.url, headers, body };
}

export function evidencePath(): string {
  return process.env.LABSCAN_EVIDENCE || "./labscan.evidence.json";
}

const EVIDENCE_CAP = 120;

export function saveEvidence(rec: Omit<EvidenceRecord, "id" | "ts">, path: string = evidencePath()): EvidenceRecord {
  const full: EvidenceRecord = {
    id: "ev-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 7),
    ts: Date.now(),
    ...rec,
    request: rec.request ? redactEvidence(rec.request) : undefined,
    response: rec.response
      ? { status: rec.response.status, headers: redactHeaders(rec.response.headers), bodyExcerpt: (rec.response.bodyExcerpt || "").slice(0, 3000) }
      : undefined,
  };
  try {
    const dir = dirname(path);
    if (dir && dir !== "." && !existsSync(dir)) mkdirSync(dir, { recursive: true });
    const list: EvidenceRecord[] = existsSync(path) ? JSON.parse(readFileSync(path, "utf8")) : [];
    list.push(full);
    while (list.length > EVIDENCE_CAP) list.shift();
    writeFileSync(path, JSON.stringify(list, null, 1));
  } catch {
    /* evidence is best-effort */
  }
  return full;
}

export function loadEvidence(path: string = evidencePath()): EvidenceRecord[] {
  try {
    return existsSync(path) ? (JSON.parse(readFileSync(path, "utf8")) as EvidenceRecord[]) : [];
  } catch {
    return [];
  }
}

export function clearEvidence(path: string = evidencePath()): void {
  try {
    rmSync(path, { force: true });
  } catch {
    /* ignore */
  }
}

/** Export one finding as a standalone, replayable test-case document. */
export function exportTestCase(rec: EvidenceRecord): string {
  return JSON.stringify(
    {
      format: "labscan-repro/1",
      id: rec.id,
      checkId: rec.checkId,
      target: rec.target,
      severity: rec.severity,
      summary: rec.summary,
      steps: rec.steps,
      expectation: rec.expectation,
      request: rec.request || null,
      capturedResponse: rec.response || null,
      note: "Replay `request` against an authorised target; `expectation` states the secure behaviour.",
    },
    null,
    1,
  );
}

// ---------------------------------------------------------------------------
// Check runner
// ---------------------------------------------------------------------------

export interface RunChecksOptions {
  concurrency?: number;
  /** Skip mutating checks (used when the run is not authorised). */
  authorised?: boolean;
  /** Profile gate: checks declare minProfile; "fast" runs everything. */
  profile?: ProfileName;
  engineName?: string;
}

const PROFILE_RANK: Record<ProfileName, number> = { fast: 0, balanced: 1, deep: 2 };

export interface RunOutcome {
  results: (CheckResult & { checkId: string; category: string })[];
  ran: number;
  skipped: number;
  errors: number;
}

export async function runChecks<Ctx>(
  specs: CheckSpec<Ctx>[],
  ctx: Ctx,
  opts: RunChecksOptions = {},
): Promise<RunOutcome> {
  const concurrency = Math.max(1, Math.min(8, opts.concurrency ?? 4));
  const engineName = opts.engineName ?? "engine";
  const out: RunOutcome = { results: [], ran: 0, skipped: 0, errors: 0 };
  const queue = specs.slice();

  async function worker(): Promise<void> {
    for (;;) {
      const spec = queue.shift();
      if (!spec) return;
      if (spec.mutating && opts.authorised === false) {
        out.skipped++;
        logExec({ ts: Date.now(), engine: engineName, checkId: spec.id, ms: 0, outcome: "skipped", detail: "mutating check requires an authorised run" });
        continue;
      }
      const t0 = Date.now();
      try {
        const results = await spec.run(ctx);
        const ms = Date.now() - t0;
        out.ran++;
        for (const r of results) out.results.push({ ...r, checkId: spec.id, category: spec.category });
        logExec({ ts: Date.now(), engine: engineName, checkId: spec.id, ms, outcome: "ok", detail: `${results.length} result(s)` });
      } catch (e) {
        const ms = Date.now() - t0;
        out.errors++;
        logExec({ ts: Date.now(), engine: engineName, checkId: spec.id, ms, outcome: "error", detail: String((e as Error)?.message ?? e) });
      }
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, Math.max(1, specs.length)) }, () => worker()));
  return out;
}

// ---------------------------------------------------------------------------
// Authorised-target configuration
// ---------------------------------------------------------------------------

/** Normalise a target to scheme://host[:port] like history.targetKey. */
export function targetKey(raw: string): string {
  let s = raw.trim().toLowerCase();
  if (!s) return "";
  if (!/^https?:\/\//.test(s)) s = "http://" + s;
  try {
    const u = new URL(s);
    const port = u.port || (u.protocol === "https:" ? "443" : "80");
    return `${u.protocol}//${u.hostname}:${port}`;
  } catch {
    return s;
  }
}

/**
 * Authorised-target allowlist. An empty list means "no allowlist configured" —
 * the per-run confirmation governs. When the list is non-empty, mutating
 * engines only run against targets whose key is listed.
 */
export function isAuthorisedTarget(rawTarget: string, allowlist: string[]): boolean {
  if (!allowlist || allowlist.length === 0) return true;
  const key = targetKey(rawTarget);
  return allowlist.some((t) => targetKey(t) === key);
}
