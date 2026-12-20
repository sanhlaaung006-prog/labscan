"use strict";
// LLM researcher coordination — LabScope + a keyless public LLM endpoint.
// After the scan (and the AI strike stage), LabScope sends a REDACTED summary
// of its findings to a keyless endpoint (Pollinations Classic still serves
// plain-text answers with no API key: ~1 request/45s per IP, prompt <= 16k
// chars) and folds the researcher's exploit analysis back into the report.
// Everything is opt-in (off by default), proxied when proxy mode is on, and
// degrades gracefully to the built-in Smart AI analysis on any failure.
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.PRESETS = exports.LLM_MODES = exports.CANDIDATES = exports.DEFAULT_ENDPOINT = void 0;
exports.normalizeLlmMode = normalizeLlmMode;
exports.llmModeLabel = llmModeLabel;
exports.resolveLlmMode = resolveLlmMode;
exports.parseChainPlan = parseChainPlan;
exports.sanitizeForLlm = sanitizeForLlm;
exports.buildPrompt = buildPrompt;
exports.askResearcher = askResearcher;
exports.probeEndpoints = probeEndpoints;
exports.entryFromPreset = entryFromPreset;
exports.defaultModelFor = defaultModelFor;
exports.normalizePool = normalizePool;
exports.askPool = askPool;
exports.probePool = probePool;
const netx = __importStar(require("./net"));
exports.DEFAULT_ENDPOINT = "https://text.pollinations.ai/{prompt}";
/** Pollinations' free lane rejects unknown bot UAs with HTTP 400 — send a browser-like one. */
const RESEARCHER_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36";
/** Known keyless LLM endpoints, probed live by discovery (Settings → AI researcher). */
exports.CANDIDATES = [
    { id: "pollinations-get", label: "Pollinations Classic (keyless GET)", url: "https://text.pollinations.ai/{prompt}" },
    { id: "pollinations-openai", label: "Pollinations Classic OpenAI lane (keyless POST)", url: "https://text.pollinations.ai/openai/chat/completions" },
];
exports.LLM_MODES = [
    { id: "auto", label: "Auto all", desc: "LabScope picks per run: leads a full attack chain when exploitable findings exist, otherwise coordinates with the AI + vuln-scans. Recommended." },
    { id: "lead", label: "Lead attack chain", desc: "The LLM leads: it plans the full chained attack and LabScope executes the matched strikes with its verified primitives (authorised runs only); unmapped steps stay as plan notes." },
    { id: "coordinate", label: "Coordinate with AI", desc: "The LLM collaborates with LabScope's built-in AI analysis and strikes to build the exploit narrative, judge coverage and suggest follow-ups. Nothing extra is executed." },
    { id: "scan", label: "Vuln scan only", desc: "Independent vulnerability review only: missed vulnerabilities, false-positive suspects, severity corrections. No attack planning, no execution." },
];
function normalizeLlmMode(v) {
    const s = String(v ?? "").trim().toLowerCase();
    return s === "lead" || s === "coordinate" || s === "scan" ? s : "auto";
}
function llmModeLabel(m) {
    return exports.LLM_MODES.find((d) => d.id === m)?.label ?? "Auto all";
}
/**
 * Auto-all resolution: with exploitable FAILs (or in Attack mode) the LLM
 * leads the chain; otherwise it coordinates + vuln-scans, analysis only.
 */
function resolveLlmMode(mode, ctx) {
    const m = normalizeLlmMode(mode);
    if (m !== "auto")
        return m;
    return ctx.failCount > 0 || ctx.isAttack ? "lead" : "coordinate";
}
/**
 * Parse the machine-readable `CHAIN-PLAN` block from a lead-mode reply:
 * the header line, then numbered (or bulleted) steps until a blank/other
 * prose line. Returns at most 8 raw step strings.
 */
function parseChainPlan(text) {
    const steps = [];
    let inBlock = false;
    for (const raw of text.split(/\r?\n/)) {
        const line = raw.trim();
        if (/^[^A-Za-z]{0,4}CHAIN-PLAN\b/i.test(line)) {
            inBlock = true;
            continue;
        }
        if (!inBlock)
            continue;
        const m = line.match(/^(?:\d+\s*[.)]|[-*])\s*(.+)$/);
        if (m && m[1].trim()) {
            steps.push(m[1].trim().slice(0, 200));
            if (steps.length >= 8)
                break;
            continue;
        }
        if (line && steps.length)
            break; // prose after the steps ends the block
    }
    return steps;
}
/** Strip credential values / cloud keys out of anything sent to a public endpoint. */
function sanitizeForLlm(text) {
    return text
        .replace(/AKIA[0-9A-Z]{16}/g, "[aws-key redacted]")
        .replace(/((?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|token)\s*[:=]\s*)\S+/gi, "$1[redacted]")
        .replace(/(credentials accepted:\s*)\S+/gi, "$1[redacted]")
        .replace(/(\b[\w.\-]+:[\w.\-!@#$%*+]{4,}\b)(?=\s+at\s+https?:\/\/)/g, "[login redacted]");
}
/** Build the researcher brief: what LabScope found and what its AI strikes did. */
function buildPrompt(args) {
    const eff = (() => {
        const m = normalizeLlmMode(args.llmMode);
        return m === "auto" ? "coordinate" : m;
    })();
    const lines = [];
    if (eff === "scan") {
        lines.push("You are an independent vulnerability scanner reviewing LabScope's results line by line for an authorised lab/CTF exercise. Reply in plain text with these sections:");
        lines.push("1) MISSED VULNERABILITIES - plausible issues LabScope did NOT report, what evidence would confirm each, and the check that proves it.");
        lines.push("2) FALSE POSITIVE SUSPECTS - findings that look overstated or benign, and why.");
        lines.push("3) SEVERITY CORRECTIONS - any finding whose FAIL/WARN rating should move, and to what.");
        lines.push("4) TOP RISKS - the three most important fixes ranked.");
        lines.push("Vulnerability review ONLY: do NOT plan attacks and do NOT give exploit steps. Be direct and specific. Do not invent findings beyond the list plus clearly-flagged suspicions. Secrets have been redacted.");
    }
    else if (eff === "lead") {
        lines.push("You are the LEAD attack planner coordinating with LabScope, an authorised lab/CTF scanner. LabScope's built-in AI strikes already ran (outcome below); you now plan the FULL chained attack so LabScope can execute it with its verified tooling. Reply in plain text with these sections:");
        lines.push("1) WHAT WAS FOUND - one line per serious issue, in plain words.");
        lines.push("2) HOW FINDINGS CHAIN - how an attacker links them into one chain: what they connect to, what each step unlocks, end goal.");
        lines.push("3) WHAT LABSCOPE TRIED - judge whether its tests were enough and name any missing checks.");
        lines.push("4) FIX ORDER - ranked fixes, exploitable FAILs first, then WARN hardening.");
        lines.push("5) CHAIN-PLAN - a numbered attack-chain plan LabScope will execute, one step per line, EXACTLY in this shape:");
        lines.push("CHAIN-PLAN");
        lines.push("1. disclosure /.env - read the exposed env file for credentials");
        lines.push("2. login /login - try the disclosed credentials");
        lines.push("Use these strike words where they fit: disclosure, login credentials, web payloads (sql injection, xss, traversal), redis, elasticsearch, ftp, smtp, memcached, docker, snmp, axfr zone transfer, tls, takeover. Order steps so each unlocks the next; max 6 steps. LabScope executes only steps it can verify with its own primitives and keeps the rest as manual notes.");
        lines.push("Be direct and specific. Do not invent findings beyond the list. Secrets have been redacted.");
    }
    else {
        lines.push("You are a security researcher coordinating WITH LabScope's built-in AI analysis, an authorised lab/CTF exercise. Its AI strike outcome is included below; build on it. Analyse ONLY the results below and reply in plain text with these sections:");
        lines.push("1) WHAT WAS FOUND - one line per serious issue, in plain words.");
        lines.push("2) HOW AN ATTACKER EXPLOITS IT - concrete attacker steps for each critical/warning finding: what they connect to, what they gain, how findings chain together.");
        lines.push("3) WHAT LABSCOPE TRIED - judge whether its tests (and AI strikes) were enough and name any missing checks.");
        lines.push("4) FIX ORDER - ranked fixes, exploitable FAILs first, then WARN hardening.");
        lines.push("5) SUGGESTED FOLLOW-UP STRIKES - a short list of extra authorised lab checks worth running next.");
        lines.push("6) MISSED VULNERABILITIES - plausible issues LabScope did not report and the check that would confirm them.");
        lines.push("Be direct and specific. Do not invent findings beyond the list. Secrets have been redacted.");
    }
    lines.push("");
    lines.push(`Target: ${args.targetDisplay} · Mode: ${args.mode} · Effort: ${args.effort} · LLM role: ${llmModeLabel(eff)}`);
    const fails = args.findings.filter((f) => f.sev === "FAIL");
    const warns = args.findings.filter((f) => f.sev === "WARN");
    lines.push(`Counts: ${fails.length} FAIL · ${warns.length} WARN · ${args.findings.length} total findings`);
    if (args.aiSummary)
        lines.push(`LabScope AI multi-attack outcome: ${args.aiSummary}`);
    lines.push("", "Findings (FAIL first):");
    let budget = 12000;
    for (const f of [...fails, ...warns].slice(0, 40)) {
        const line = `- [${f.sev}] (${f.section}) ${f.title}${f.detail ? " — " + f.detail : ""}`.slice(0, 300);
        if (budget <= 0)
            break;
        lines.push(line);
        budget -= line.length;
    }
    return sanitizeForLlm(lines.join("\n")).slice(0, 12000);
}
/**
 * Ask the keyless endpoint. Two shapes are supported:
 * - GET template (Pollinations Classic): `{prompt}` is replaced with the
 *   URL-encoded prompt (or appended), plain-text reply.
 * - OpenAI-style POST (`.../chat/completions`): JSON in/out, no key.
 */
async function askResearcher(endpoint, prompt, timeoutMs = 30000, extra = {}) {
    const t0 = Date.now();
    const err = (m) => ({ ok: false, text: "", ms: Date.now() - t0, error: m });
    const ep = (endpoint || "").trim() || exports.DEFAULT_ENDPOINT;
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), timeoutMs);
    try {
        let text = "";
        if (ep.includes("/chat/completions")) {
            const headers = { "content-type": "application/json", "user-agent": RESEARCHER_UA };
            if (extra.apiKey)
                headers["authorization"] = `Bearer ${extra.apiKey}`;
            const res = await netx.proxyFetch(ep, {
                method: "POST",
                headers,
                body: JSON.stringify({ model: extra.model || defaultModelFor(ep), messages: [{ role: "user", content: prompt }] }),
                signal: ctl.signal,
            });
            if (!res.ok)
                return err(`HTTP ${res.status}${res.status === 402 || res.status === 429 ? " (rate-limited free lane: ~1 request/45s, max 100/day)" : ""}`);
            const data = (await res.json().catch(() => null));
            text = String(data?.choices?.[0]?.message?.content ?? "");
        }
        else {
            let url = ep.includes("{prompt}")
                ? ep.replace("{prompt}", encodeURIComponent(prompt))
                : `${ep.replace(/\/+$/, "")}/${encodeURIComponent(prompt)}`;
            if (!/[?&]seed=/.test(url))
                url += `${url.includes("?") ? "&" : "?"}seed=${Math.floor(Math.random() * 1_000_000_000)}`;
            const res = await netx.proxyFetch(url, { headers: { "user-agent": RESEARCHER_UA }, signal: ctl.signal });
            if (!res.ok)
                return err(`HTTP ${res.status}${res.status === 402 || res.status === 429 ? " (rate-limited free lane: ~1 request/45s, max 100/day)" : ""}`);
            text = await res.text().catch(() => "");
        }
        text = text.trim().slice(0, 9000);
        if (!text)
            return err("empty reply from endpoint");
        return { ok: true, text, ms: Date.now() - t0 };
    }
    catch (e) {
        const msg = e?.name === "AbortError"
            ? `timeout after ${Math.round(timeoutMs / 1000)}s`
            : String(e?.message ?? e).slice(0, 160);
        return err(msg);
    }
    finally {
        clearTimeout(timer);
    }
}
/** Probe the known keyless candidates from this device (deployment discovery). */
async function probeEndpoints(timeoutMs = 15000) {
    const out = [];
    for (let i = 0; i < exports.CANDIDATES.length; i++) {
        const c = exports.CANDIDATES[i];
        const r = await askResearcher(c.url, "Reply with exactly: OK", timeoutMs);
        out.push({ id: c.id, label: c.label, url: c.url, ok: r.ok, ms: r.ms, error: r.error });
        if (i < exports.CANDIDATES.length - 1)
            await new Promise((res) => setTimeout(res, 1200));
    }
    return out;
}
/** Built-in endpoint presets (keyless lanes + free-tier key lanes). */
exports.PRESETS = [
    { id: "pollinations-get", label: "Pollinations Classic GET", url: "https://text.pollinations.ai/{prompt}", keyless: true, hint: "No key. ~1 req/45s per network." },
    { id: "pollinations-post", label: "Pollinations OpenAI lane", url: "https://text.pollinations.ai/openai/chat/completions", model: "gpt-oss-20b", keyless: true, hint: "No key. ~1 req/45s per network." },
    { id: "openrouter", label: "OpenRouter (free models)", url: "https://openrouter.ai/api/v1/chat/completions", model: "openrouter/free", keyless: false, hint: "Free key at openrouter.ai." },
    { id: "gemini", label: "Gemini (AI Studio free key)", url: "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions", model: "gemini-3.8-flash", keyless: false, hint: "Free key at aistudio.google.com/apikey." },
    { id: "groq", label: "Groq (free tier key)", url: "https://api.groq.com/openai/v1/chat/completions", model: "openai/gpt-oss-120b", keyless: false, hint: "Free key at console.groq.com." },
    { id: "openai", label: "OpenAI", url: "https://api.openai.com/v1/chat/completions", model: "gpt-4o-mini", keyless: false, hint: "Paid key at platform.openai.com." },
];
function entryFromPreset(p) {
    return {
        id: `${p.id}-${Math.random().toString(36).slice(2, 8)}`,
        label: p.label, url: p.url, model: p.model, enabled: true,
    };
}
/** Sensible default model per endpoint host when an entry leaves model blank. */
function defaultModelFor(url) {
    if (url.includes("openrouter"))
        return "openrouter/free";
    if (url.includes("generativelanguage"))
        return "gemini-3.8-flash";
    if (url.includes("groq"))
        return "openai/gpt-oss-120b";
    if (url.includes("pollinations"))
        return "gpt-oss-20b";
    return "gpt-4o-mini";
}
/** Validate/normalize a raw pool (config/UI input): cap 12, http(s) URLs only. */
function normalizePool(raw) {
    if (!Array.isArray(raw))
        return [];
    const out = [];
    for (const item of raw.slice(0, 12)) {
        if (!item || typeof item !== "object")
            continue;
        const r = item;
        const url = typeof r.url === "string" ? r.url.trim().slice(0, 400) : "";
        if (!/^https?:\/\//i.test(url))
            continue;
        let host = "endpoint";
        try {
            host = new URL(url).host;
        }
        catch { /* keep default */ }
        out.push({
            id: typeof r.id === "string" && r.id ? r.id.slice(0, 40) : `e${out.length}`,
            label: (typeof r.label === "string" && r.label.trim() ? r.label.trim() : host).slice(0, 40),
            url,
            apiKey: typeof r.apiKey === "string" && r.apiKey.trim() ? r.apiKey.trim().slice(0, 220) : undefined,
            model: typeof r.model === "string" && r.model.trim() ? r.model.trim().slice(0, 80) : undefined,
            enabled: r.enabled !== false,
        });
    }
    return out;
}
/**
 * Try the pool in rotated order until one endpoint answers. Failures are
 * silent to the caller except for the returned attempts list — the rotating
 * start point spreads load across lanes (each free lane has its own quota).
 */
async function askPool(entries, prompt, opts = {}) {
    const t0 = Date.now();
    const pool = entries.filter((e) => e.enabled !== false && /^https?:\/\//i.test(e.url || ""));
    const timeoutMs = opts.timeoutMs ?? 60_000;
    const perAttemptMs = opts.perAttemptMs ?? 22_000;
    const maxAttempts = Math.min(opts.maxAttempts ?? 4, pool.length);
    const attempts = [];
    if (!pool.length)
        return { ok: false, text: "", ms: 0, usedIndex: -1, attempts, error: "no enabled endpoints in pool" };
    const start = ((opts.startIndex || 0) % pool.length + pool.length) % pool.length;
    for (let n = 0; n < maxAttempts; n++) {
        const idx = (start + n) % pool.length;
        const entry = pool[idx];
        const remaining = timeoutMs - (Date.now() - t0);
        if (remaining <= 1500)
            break;
        opts.onAttempt?.(`LLM researcher: trying ${entry.label} (${n + 1}/${maxAttempts}, pool rotation)`);
        const r = await askResearcher(entry.url, prompt, Math.min(perAttemptMs, remaining), { apiKey: entry.apiKey, model: entry.model });
        if (r.ok && r.text.trim())
            return { ...r, used: entry, usedIndex: idx, attempts, ms: Date.now() - t0 };
        attempts.push({ label: entry.label, url: entry.url, error: r.error || "empty reply" });
    }
    return {
        ok: false, text: "", ms: Date.now() - t0, usedIndex: -1, attempts,
        error: attempts.length ? attempts.map((a) => `${a.label}: ${a.error}`).join("; ") : "no attempts made",
    };
}
/** Probe every pool entry once (discovery UI). */
async function probePool(entries, timeoutMs = 12000) {
    const out = [];
    for (let i = 0; i < entries.length; i++) {
        const e = entries[i];
        const r = await askResearcher(e.url, "Reply with exactly: OK", timeoutMs, { apiKey: e.apiKey, model: e.model });
        out.push({ id: e.id, label: e.label, url: e.url, ok: r.ok, ms: r.ms, error: r.error });
        if (i < entries.length - 1)
            await new Promise((res) => setTimeout(res, 800));
    }
    return out;
}
