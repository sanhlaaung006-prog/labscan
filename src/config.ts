// LabScope shared configuration (CLI defaults + web UI Settings).
// Stored as JSON so it can be edited by hand or from the UI Settings page.
// Location: $LABSCAN_CONFIG, else ./labscan.config.json in the working
// directory (repo root when run as `node dist/labscan.js --ui`).
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export type ThemeMode = "system" | "light" | "dark";
export type ResultView = "both" | "summary" | "raw";

export interface LabConfig {
  theme: ThemeMode;
  seed: string; // dynamic-colour seed, #RRGGBB (Material You)
  defaultEffort: number; // 1 Lite, 2 Medium, 3 Max
  timeoutMs: number; // per-connection probe timeout
  subdomains: boolean; // Max: subdomain brute force
  paths: boolean; // Max: path discovery
  bruteLoginDefault: boolean; // Max: pre-tick "try lab logins"
  rememberTarget: boolean; // UI: restore last scanned target
  resultView: ResultView; // UI: how results are shown first
}

export const DEFAULT_CONFIG: LabConfig = {
  theme: "system",
  seed: "#6750A4", // Material Design 3 baseline purple
  defaultEffort: 2,
  timeoutMs: 900,
  subdomains: true,
  paths: true,
  bruteLoginDefault: false,
  rememberTarget: true,
  resultView: "both",
};

export function configPath(): string {
  return process.env.LABSCAN_CONFIG || join(process.cwd(), "labscan.config.json");
}

const SEED_RE = /^#[0-9a-fA-F]{6}$/;

/** Merge untrusted input onto a base config, keeping only valid fields. */
export function sanitizeConfig(raw: unknown, base: LabConfig = DEFAULT_CONFIG): LabConfig {
  const out: LabConfig = { ...base };
  if (!raw || typeof raw !== "object") return out;
  const r = raw as Record<string, unknown>;
  if (r.theme === "system" || r.theme === "light" || r.theme === "dark") out.theme = r.theme;
  if (typeof r.seed === "string" && SEED_RE.test(r.seed)) out.seed = r.seed.toUpperCase();
  const eff = parseInt(String(r.defaultEffort ?? ""), 10);
  if (eff >= 1 && eff <= 3) out.defaultEffort = eff;
  const to = parseInt(String(r.timeoutMs ?? ""), 10);
  if (!Number.isNaN(to)) out.timeoutMs = Math.min(5000, Math.max(200, to));
  if (typeof r.subdomains === "boolean") out.subdomains = r.subdomains;
  if (typeof r.paths === "boolean") out.paths = r.paths;
  if (typeof r.bruteLoginDefault === "boolean") out.bruteLoginDefault = r.bruteLoginDefault;
  if (typeof r.rememberTarget === "boolean") out.rememberTarget = r.rememberTarget;
  if (r.resultView === "both" || r.resultView === "summary" || r.resultView === "raw") {
    out.resultView = r.resultView;
  }
  return out;
}

export function loadConfig(path: string = configPath()): LabConfig {
  try {
    if (!existsSync(path)) return { ...DEFAULT_CONFIG };
    return sanitizeConfig(JSON.parse(readFileSync(path, "utf8")));
  } catch {
    return { ...DEFAULT_CONFIG };
  }
}

export function saveConfig(cfg: LabConfig, path: string = configPath()): LabConfig {
  const clean = sanitizeConfig(cfg);
  writeFileSync(path, JSON.stringify(clean, null, 2) + "\n", "utf8");
  return clean;
}
