"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.DEFAULT_CONFIG = void 0;
exports.configPath = configPath;
exports.sanitizeConfig = sanitizeConfig;
exports.loadConfig = loadConfig;
exports.saveConfig = saveConfig;
// LabScope shared configuration (CLI defaults + web UI Settings).
// Stored as JSON so it can be edited by hand or from the UI Settings page.
// Location: $LABSCAN_CONFIG, else ./labscan.config.json in the working
// directory (repo root when run as `node dist/labscan.js --ui`).
const node_fs_1 = require("node:fs");
const node_path_1 = require("node:path");
const researcher_1 = require("./researcher");
exports.DEFAULT_CONFIG = {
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
function configPath() {
    return process.env.LABSCAN_CONFIG || (0, node_path_1.join)(process.cwd(), "labscan.config.json");
}
const SEED_RE = /^#[0-9a-fA-F]{6}$/;
/** Merge untrusted input onto a base config, keeping only valid fields. */
function sanitizeConfig(raw, base = exports.DEFAULT_CONFIG) {
    const out = { ...base };
    if (!raw || typeof raw !== "object")
        return out;
    const r = raw;
    if (r.theme === "system" || r.theme === "light" || r.theme === "dark")
        out.theme = r.theme;
    if (typeof r.seed === "string" && SEED_RE.test(r.seed))
        out.seed = r.seed.toUpperCase();
    const eff = parseFloat(String(r.defaultEffort ?? ""));
    if (!Number.isNaN(eff) && eff >= 1 && eff <= 3)
        out.defaultEffort = Math.round(eff * 100) / 100;
    const to = parseInt(String(r.timeoutMs ?? ""), 10);
    if (!Number.isNaN(to))
        out.timeoutMs = Math.min(5000, Math.max(200, to));
    if (typeof r.subdomains === "boolean")
        out.subdomains = r.subdomains;
    if (typeof r.paths === "boolean")
        out.paths = r.paths;
    // Lab-login settings (relocated from the Scan screen into Settings/config).
    // `bruteLoginDefault` is the old key name, still accepted as an alias.
    if (typeof r.labLoginEnabled === "boolean")
        out.labLoginEnabled = r.labLoginEnabled;
    else if (typeof r.bruteLoginDefault === "boolean")
        out.labLoginEnabled = r.bruteLoginDefault;
    if (typeof r.labLoginCreds === "string")
        out.labLoginCreds = r.labLoginCreds.slice(0, 20000);
    if (typeof r.labLoginUrl === "string")
        out.labLoginUrl = r.labLoginUrl.trim().slice(0, 400);
    if (typeof r.labLoginUserField === "string" && r.labLoginUserField.trim()) {
        out.labLoginUserField = r.labLoginUserField.trim().slice(0, 80);
    }
    if (typeof r.labLoginPassField === "string" && r.labLoginPassField.trim()) {
        out.labLoginPassField = r.labLoginPassField.trim().slice(0, 80);
    }
    if (typeof r.rememberTarget === "boolean")
        out.rememberTarget = r.rememberTarget;
    for (const k of ["whoisGeo", "tlsAudit", "deepHttp", "exposureProbes", "smartProbes", "activeProbes", "udpScan", "reverseEngineering", "aiAttack", "llmResearch", "maxConfirmed",
        "techFingerprint", "headerQuality", "mixedContent", "errorHandling", "openRedirect", "hostInjection", "dirListing", "wellKnown", "emailSec", "dnsSecurity", "serviceExposure", "certIntel", "tlsDeep",
        "amoledBlack", "reduceMotion", "headerAutoCollapse", "toolsDefaultOpen", "autoDownloadReport", "termsAgreed", "notifyDone"]) {
        if (typeof r[k] === "boolean")
            out[k] = r[k];
    }
    if (r.proxyMode === "off" || r.proxyMode === "custom" || r.proxyMode === "tor-auto")
        out.proxyMode = r.proxyMode;
    if (typeof r.proxyUrl === "string")
        out.proxyUrl = r.proxyUrl.trim().slice(0, 500);
    if (typeof r.dohUrl === "string")
        out.dohUrl = r.dohUrl.trim().slice(0, 300);
    if (typeof r.llmEndpoint === "string")
        out.llmEndpoint = r.llmEndpoint.trim().slice(0, 400);
    out.llmEndpoints = (0, researcher_1.normalizePool)(r.llmEndpoints);
    if (!out.llmEndpoints.length && out.llmEndpoint) {
        out.llmEndpoints = (0, researcher_1.normalizePool)([{ label: "Custom endpoint", url: out.llmEndpoint, enabled: true }]);
    }
    out.llmMode = (0, researcher_1.normalizeLlmMode)(r.llmMode);
    if (typeof r.hackerMode === "boolean")
        out.hackerMode = r.hackerMode;
    const scd = parseInt(String(r.scanCooldownSec ?? ""), 10);
    if (!Number.isNaN(scd))
        out.scanCooldownSec = Math.min(3600, Math.max(0, scd));
    const lni = parseInt(String(r.llmNextIndex ?? ""), 10);
    if (!Number.isNaN(lni))
        out.llmNextIndex = Math.min(11, Math.max(0, lni));
    const lma = parseInt(String(r.labLoginMaxAttempts ?? ""), 10);
    if (!Number.isNaN(lma))
        out.labLoginMaxAttempts = Math.min(250, Math.max(10, lma));
    if (typeof r.userAgent === "string")
        out.userAgent = r.userAgent.trim().slice(0, 200);
    const gap = parseInt(String(r.requestDelayMs ?? ""), 10);
    if (!Number.isNaN(gap))
        out.requestDelayMs = Math.min(5000, Math.max(0, gap));
    if (typeof r.scanPorts === "string")
        out.scanPorts = r.scanPorts.trim().slice(0, 300);
    if (typeof r.scanScope === "string")
        out.scanScope = r.scanScope.trim().slice(0, 500);
    if (r.textScale === "small" || r.textScale === "normal" || r.textScale === "large")
        out.textScale = r.textScale;
    if (r.autoDownloadFormat === "md" || r.autoDownloadFormat === "json" || r.autoDownloadFormat === "both")
        out.autoDownloadFormat = r.autoDownloadFormat;
    if (r.uiDensity === "comfortable" || r.uiDensity === "compact")
        out.uiDensity = r.uiDensity;
    if (r.defaultHackMode === "off" || r.defaultHackMode === "focused" || r.defaultHackMode === "aggressive" || r.defaultHackMode === "full")
        out.defaultHackMode = r.defaultHackMode;
    if (r.resultView === "both" || r.resultView === "summary" || r.resultView === "raw") {
        out.resultView = r.resultView;
    }
    return out;
}
function loadConfig(path = configPath()) {
    try {
        if (!(0, node_fs_1.existsSync)(path))
            return { ...exports.DEFAULT_CONFIG };
        return sanitizeConfig(JSON.parse((0, node_fs_1.readFileSync)(path, "utf8")));
    }
    catch {
        return { ...exports.DEFAULT_CONFIG };
    }
}
function saveConfig(cfg, path = configPath()) {
    const clean = sanitizeConfig(cfg);
    (0, node_fs_1.writeFileSync)(path, JSON.stringify(clean, null, 2) + "\n", "utf8");
    return clean;
}
