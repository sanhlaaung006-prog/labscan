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
exports.DEFAULT_CONFIG = {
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
    const eff = parseInt(String(r.defaultEffort ?? ""), 10);
    if (eff >= 1 && eff <= 3)
        out.defaultEffort = eff;
    const to = parseInt(String(r.timeoutMs ?? ""), 10);
    if (!Number.isNaN(to))
        out.timeoutMs = Math.min(5000, Math.max(200, to));
    if (typeof r.subdomains === "boolean")
        out.subdomains = r.subdomains;
    if (typeof r.paths === "boolean")
        out.paths = r.paths;
    if (typeof r.bruteLoginDefault === "boolean")
        out.bruteLoginDefault = r.bruteLoginDefault;
    if (typeof r.rememberTarget === "boolean")
        out.rememberTarget = r.rememberTarget;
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
