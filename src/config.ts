// LabScope shared configuration (CLI defaults + web UI Settings).
// Stored as JSON so it can be edited by hand or from the UI Settings page.
// Location: $LABSCAN_CONFIG, else ./labscan.config.json in the working
// directory (repo root when run as `node dist/labscan.js --ui`).
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { normalizePool, normalizeLlmMode, type LlmEndpointEntry, type LlmMode } from "./researcher";

export type ThemeMode = "system" | "light" | "dark";
export type ResultView = "both" | "summary" | "raw";
export type ProxyMode = "off" | "custom" | "tor-auto";

export interface LabConfig {
  theme: ThemeMode;
  seed: string; // dynamic-colour seed, #RRGGBB (Material You)
  defaultEffort: number; // 1 Lite, 2 Medium, 3 Max
  timeoutMs: number; // per-connection probe timeout
  subdomains: boolean; // Max: subdomain brute force
  paths: boolean; // Max: path discovery
  labLoginEnabled: boolean; // Max: run the lab-login test (Settings)
  labLoginCreds: string; // optional user:pass lines; blank = built-in list
  labLoginUrl: string; // optional login form URL; blank = auto-discover
  labLoginUserField: string; // form username field (auto-discovered if possible)
  labLoginPassField: string; // form password field
  rememberTarget: boolean; // UI: restore last scanned target
  whoisGeo: boolean; // tool toggle: WHOIS + geo lookup
  tlsAudit: boolean; // tool toggle: TLS certificate audit
  deepHttp: boolean; // tool toggle: methods + fingerprint probes (Medium+)
  exposureProbes: boolean; // tool toggle: verified exposure probes (Medium+)
  smartProbes: boolean; // tool toggle: smart follow-up probes (Medium+)
  activeProbes: boolean; // tool toggle: active attack probes (Max+authorised, opt-in)
  udpScan: boolean; // tool toggle: packet-level UDP scan (effort >= 1.5)
  reverseEngineering: boolean; // tool toggle: automated RE triage (Max, on artifact hits)
  aiAttack: boolean; // tool toggle: AI multi-planned attacking (last stage, Max/Attack)
  llmResearch: boolean; // coordinate with a keyless LLM researcher endpoint after the scan (opt-in)
  llmEndpoint: string; // legacy single LLM endpoint (blank = Pollinations Classic; pool below wins)
  llmEndpoints: LlmEndpointEntry[]; // rotating LLM endpoint pool (url + optional key/model per entry)
  llmNextIndex: number; // rotation cursor into llmEndpoints for the next researcher call
  llmMode: LlmMode; // auto (resolve per run) | lead (LLM plans chain) | coordinate (with AI) | scan (vuln review only)
  hackerMode: boolean; // full hacker mode tool toggle: reuse found creds/results everywhere + strike all surfaces (time-boxed, authorised only)
  scanCooldownSec: number; // same-target re-scan cooldown in seconds (0 = off; default 60) — scan memory saver
  proxyMode: ProxyMode; // anonymity at scan start: off | custom | tor-auto
  proxyUrl: string; // custom proxy URL: socks5://host:port or http://host:port
  dohUrl: string; // DNS-over-HTTPS endpoint for proxy-mode DNS (blank = https://dns.google/resolve; env LABSCAN_DOH_URL wins)
  labLoginMaxAttempts: number; // cap on lab-login attempts per run (10..250; effort still scales below it)
  maxConfirmed: boolean; // UI: one-time Max authorised confirmation has been shown/done
  resultView: ResultView; // UI: how results are shown first
  // Toolchain toggles (v16.2): one per new toolchain module.
  techFingerprint: boolean;
  headerQuality: boolean;
  mixedContent: boolean;
  errorHandling: boolean;
  openRedirect: boolean;
  hostInjection: boolean;
  dirListing: boolean;
  wellKnown: boolean;
  emailSec: boolean;
  dnsSecurity: boolean;
  serviceExposure: boolean;
  certIntel: boolean;
  tlsDeep: boolean;
  // Interface customisation (v16.2).
  amoledBlack: boolean; // dark theme becomes pure black (AMOLED)
  uiDensity: "comfortable" | "compact"; // card density
  reduceMotion: boolean; // disable animations/transitions
  headerAutoCollapse: boolean; // compact the header on scroll
  toolsDefaultOpen: boolean; // Tools card starts expanded
  defaultHackMode: "off" | "focused" | "aggressive" | "full"; // AutoHack card default
  autoDownloadReport: boolean; // auto-download .md after a scan
  termsAgreed: boolean; // first-run terms dialog acknowledged
  // Requests & scope (v16.3).
  userAgent: string; // custom User-Agent for scan requests (blank = LabScope default)
  requestDelayMs: number; // politeness gap between scan requests (0 = full speed)
  scanPorts: string; // custom port list for the port scan (e.g. "22,80,443,8080"; blank = built-in)
  scanScope: string; // comma domain allowlist — targets outside it are refused (blank = no limit)
  notifyDone: boolean; // browser notification when a scan finishes
  textScale: "small" | "normal" | "large"; // UI text size
  autoDownloadFormat: "md" | "json" | "both"; // which report(s) auto-download
}

export const DEFAULT_CONFIG: LabConfig = {
  theme: "system",
  seed: "#6750A4", // Material Design 3 baseline purple
  defaultEffort: 2,
  timeoutMs: 900,
  subdomains: true,
  paths: true,
  labLoginEnabled: false,
  labLoginCreds: "",
  labLoginUrl: "",
  labLoginUserField: "username",
  labLoginPassField: "password",
  rememberTarget: true,
  whoisGeo: true,
  tlsAudit: true,
  deepHttp: true,
  exposureProbes: true,
  smartProbes: true,
  activeProbes: false,
  udpScan: true,
  reverseEngineering: true,
  aiAttack: true,
  llmResearch: false,
  llmEndpoint: "",
  llmEndpoints: [],
  llmNextIndex: 0,
  llmMode: "auto",
  hackerMode: false,
  scanCooldownSec: 60,
  proxyMode: "off",
  proxyUrl: "",
  dohUrl: "",
  labLoginMaxAttempts: 250,
  maxConfirmed: false,
  resultView: "both",
  techFingerprint: true,
  headerQuality: true,
  mixedContent: true,
  errorHandling: true,
  openRedirect: true,
  hostInjection: true,
  dirListing: true,
  wellKnown: true,
  emailSec: true,
  dnsSecurity: true,
  serviceExposure: true,
  certIntel: true,
  tlsDeep: true,
  amoledBlack: false,
  uiDensity: "comfortable",
  reduceMotion: false,
  headerAutoCollapse: true,
  toolsDefaultOpen: false,
  defaultHackMode: "off",
  autoDownloadReport: false,
  termsAgreed: false,
  userAgent: "",
  requestDelayMs: 0,
  scanPorts: "",
  scanScope: "",
  notifyDone: false,
  textScale: "normal",
  autoDownloadFormat: "md",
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
  const eff = parseFloat(String(r.defaultEffort ?? ""));
  if (!Number.isNaN(eff) && eff >= 1 && eff <= 3) out.defaultEffort = Math.round(eff * 100) / 100;
  const to = parseInt(String(r.timeoutMs ?? ""), 10);
  if (!Number.isNaN(to)) out.timeoutMs = Math.min(5000, Math.max(200, to));
  if (typeof r.subdomains === "boolean") out.subdomains = r.subdomains;
  if (typeof r.paths === "boolean") out.paths = r.paths;
  // Lab-login settings (relocated from the Scan screen into Settings/config).
  // `bruteLoginDefault` is the old key name, still accepted as an alias.
  if (typeof r.labLoginEnabled === "boolean") out.labLoginEnabled = r.labLoginEnabled;
  else if (typeof r.bruteLoginDefault === "boolean") out.labLoginEnabled = r.bruteLoginDefault;
  if (typeof r.labLoginCreds === "string") out.labLoginCreds = r.labLoginCreds.slice(0, 20000);
  if (typeof r.labLoginUrl === "string") out.labLoginUrl = r.labLoginUrl.trim().slice(0, 400);
  if (typeof r.labLoginUserField === "string" && r.labLoginUserField.trim()) {
    out.labLoginUserField = r.labLoginUserField.trim().slice(0, 80);
  }
  if (typeof r.labLoginPassField === "string" && r.labLoginPassField.trim()) {
    out.labLoginPassField = r.labLoginPassField.trim().slice(0, 80);
  }
  if (typeof r.rememberTarget === "boolean") out.rememberTarget = r.rememberTarget;
  for (const k of ["whoisGeo", "tlsAudit", "deepHttp", "exposureProbes", "smartProbes", "activeProbes", "udpScan", "reverseEngineering", "aiAttack", "llmResearch", "maxConfirmed",
    "techFingerprint", "headerQuality", "mixedContent", "errorHandling", "openRedirect", "hostInjection", "dirListing", "wellKnown", "emailSec", "dnsSecurity", "serviceExposure", "certIntel", "tlsDeep",
    "amoledBlack", "reduceMotion", "headerAutoCollapse", "toolsDefaultOpen", "autoDownloadReport", "termsAgreed", "notifyDone"] as const) {
    if (typeof r[k] === "boolean") out[k] = r[k] as boolean;
  }
  if (r.proxyMode === "off" || r.proxyMode === "custom" || r.proxyMode === "tor-auto") out.proxyMode = r.proxyMode;
  if (typeof r.proxyUrl === "string") out.proxyUrl = r.proxyUrl.trim().slice(0, 500);
  if (typeof r.dohUrl === "string") out.dohUrl = r.dohUrl.trim().slice(0, 300);
  if (typeof r.llmEndpoint === "string") out.llmEndpoint = r.llmEndpoint.trim().slice(0, 400);
  out.llmEndpoints = normalizePool(r.llmEndpoints);
  if (!out.llmEndpoints.length && out.llmEndpoint) {
    out.llmEndpoints = normalizePool([{ label: "Custom endpoint", url: out.llmEndpoint, enabled: true }]);
  }
  out.llmMode = normalizeLlmMode(r.llmMode);
  if (typeof r.hackerMode === "boolean") out.hackerMode = r.hackerMode;
  const scd = parseInt(String(r.scanCooldownSec ?? ""), 10);
  if (!Number.isNaN(scd)) out.scanCooldownSec = Math.min(3600, Math.max(0, scd));
  const lni = parseInt(String(r.llmNextIndex ?? ""), 10);
  if (!Number.isNaN(lni)) out.llmNextIndex = Math.min(11, Math.max(0, lni));
  const lma = parseInt(String(r.labLoginMaxAttempts ?? ""), 10);
  if (!Number.isNaN(lma)) out.labLoginMaxAttempts = Math.min(250, Math.max(10, lma));
  if (typeof r.userAgent === "string") out.userAgent = r.userAgent.trim().slice(0, 200);
  const gap = parseInt(String(r.requestDelayMs ?? ""), 10);
  if (!Number.isNaN(gap)) out.requestDelayMs = Math.min(5000, Math.max(0, gap));
  if (typeof r.scanPorts === "string") out.scanPorts = r.scanPorts.trim().slice(0, 300);
  if (typeof r.scanScope === "string") out.scanScope = r.scanScope.trim().slice(0, 500);
  if (r.textScale === "small" || r.textScale === "normal" || r.textScale === "large") out.textScale = r.textScale;
  if (r.autoDownloadFormat === "md" || r.autoDownloadFormat === "json" || r.autoDownloadFormat === "both") out.autoDownloadFormat = r.autoDownloadFormat;
  if (r.uiDensity === "comfortable" || r.uiDensity === "compact") out.uiDensity = r.uiDensity;
  if (r.defaultHackMode === "off" || r.defaultHackMode === "focused" || r.defaultHackMode === "aggressive" || r.defaultHackMode === "full") out.defaultHackMode = r.defaultHackMode;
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
