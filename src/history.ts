// Scan history + same-target cooldown ("scan memory").
// Every completed scan is appended to labscan.history.json on disk so
// LabScope remembers what it ran — including whether credentials were
// cracked — and refuses to re-scan the same target inside the cooldown
// window (default 60s), saving time/energy and sparing the target.
// Passwords are NEVER stored here: only counts, top FAIL titles and a
// cracked/not-cracked flag with the surface label.

import { existsSync, readFileSync, writeFileSync, unlinkSync } from "node:fs";
import { join } from "node:path";

export interface ScanHistoryEntry {
  ts: number;
  date: string;
  target: string;
  targetKey: string;
  mode: string;
  effort: number;
  authorised: boolean;
  durationSec: number;
  counts: { PASS: number; WARN: number; FAIL: number; INFO: number };
  topFails: string[];
  cracked: boolean;
  crackedDetail: string;
  llmMode: string;
  hackerMode: boolean;
}

export function historyPath(): string {
  return process.env.LABSCAN_HISTORY || join(process.cwd(), "labscan.history.json");
}

/** Normalise a target string to scheme://host:port so `example.com`,
 *  `http://example.com/` and `https://example.com:443/x` keys differ only
 *  where they genuinely point elsewhere (scheme/port). */
export function targetKey(raw: string): string {
  const t = (raw || "").trim().toLowerCase();
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(t) ? t : `http://${t}`);
    const port = u.port || (u.protocol === "https:" ? "443" : "80");
    return `${u.protocol}//${u.hostname}:${port}`;
  } catch {
    return t.replace(/\/+$/, "");
  }
}

function saneEntry(o: Record<string, unknown>): ScanHistoryEntry | null {
  if (typeof o.ts !== "number" || typeof o.targetKey !== "string") return null;
  const c = (o.counts && typeof o.counts === "object" ? o.counts : {}) as Record<string, unknown>;
  const num = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) ? v : 0);
  return {
    ts: o.ts,
    date: typeof o.date === "string" ? o.date.slice(0, 40) : "",
    target: typeof o.target === "string" ? o.target.slice(0, 300) : "",
    targetKey: o.targetKey.slice(0, 200),
    mode: typeof o.mode === "string" ? o.mode.slice(0, 20) : "auto",
    effort: num(o.effort),
    authorised: o.authorised === true,
    durationSec: Math.round(num(o.durationSec) * 10) / 10,
    counts: { PASS: num(c.PASS), WARN: num(c.WARN), FAIL: num(c.FAIL), INFO: num(c.INFO) },
    topFails: Array.isArray(o.topFails) ? o.topFails.filter((x): x is string => typeof x === "string").slice(0, 5).map((x) => x.slice(0, 160)) : [],
    cracked: o.cracked === true,
    crackedDetail: typeof o.crackedDetail === "string" ? o.crackedDetail.slice(0, 200) : "",
    llmMode: typeof o.llmMode === "string" ? o.llmMode.slice(0, 20) : "",
    hackerMode: o.hackerMode === true,
  };
}

export function loadHistory(path: string = historyPath()): ScanHistoryEntry[] {
  try {
    if (!existsSync(path)) return [];
    const raw = JSON.parse(readFileSync(path, "utf8")) as unknown;
    if (!Array.isArray(raw)) return [];
    const out: ScanHistoryEntry[] = [];
    for (const e of raw) {
      if (e && typeof e === "object") {
        const s = saneEntry(e as Record<string, unknown>);
        if (s) out.push(s);
      }
    }
    return out;
  } catch {
    return [];
  }
}

export function appendHistory(entry: ScanHistoryEntry, cap = 200, path: string = historyPath()): void {
  try {
    const h = loadHistory(path);
    h.push(entry);
    writeFileSync(path, JSON.stringify(h.slice(-cap), null, 2) + "\n");
  } catch { /* history is best-effort memory, never break a scan for it */ }
}

export function lastForTarget(key: string, path: string = historyPath()): ScanHistoryEntry | null {
  const h = loadHistory(path);
  for (let i = h.length - 1; i >= 0; i--) {
    if (h[i].targetKey === key) return h[i];
  }
  return null;
}

export interface CooldownState {
  blocked: boolean;
  remainingSec: number;
  last: ScanHistoryEntry | null;
}

/** Is this target inside its post-scan cooldown? cooldownSec <= 0 disables. */
export function cooldownState(rawTarget: string, cooldownSec: number, now: number = Date.now(), path: string = historyPath()): CooldownState {
  const last = lastForTarget(targetKey(rawTarget), path);
  if (!cooldownSec || cooldownSec <= 0 || !last) return { blocked: false, remainingSec: 0, last };
  const remaining = cooldownSec - (now - last.ts) / 1000;
  if (remaining <= 0) return { blocked: false, remainingSec: 0, last };
  return { blocked: true, remainingSec: Math.ceil(remaining), last };
}

/** One-line human summary of a remembered run (blocked messages, UI list). */
export function describeLast(e: ScanHistoryEntry): string {
  const when = e.date ? e.date.replace("T", " ").slice(0, 16) : "";
  const parts = [
    when,
    `${e.counts.FAIL} FAIL · ${e.counts.WARN} WARN · ${e.counts.PASS} PASS`,
    `${e.durationSec}s`,
    e.cracked ? `cracked: ${e.crackedDetail || "credentials accepted"}` : "not cracked",
  ];
  if (e.topFails[0]) parts.push(`top: ${e.topFails[0]}`);
  return parts.filter(Boolean).join(" · ");
}

/** Remove the history file entirely (best-effort). */
export function clearHistory(path: string = historyPath()): void {
  try {
    unlinkSync(path);
  } catch {
    /* already gone */
  }
}
