"use strict";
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
Object.defineProperty(exports, "__esModule", { value: true });
exports.profileForEffort = profileForEffort;
exports.logExec = logExec;
exports.getExecLog = getExecLog;
exports.redactHeaders = redactHeaders;
exports.redactEvidence = redactEvidence;
exports.evidencePath = evidencePath;
exports.saveEvidence = saveEvidence;
exports.loadEvidence = loadEvidence;
exports.clearEvidence = clearEvidence;
exports.exportTestCase = exportTestCase;
exports.runChecks = runChecks;
exports.targetKey = targetKey;
exports.isAuthorisedTarget = isAuthorisedTarget;
const node_fs_1 = require("node:fs");
const node_path_1 = require("node:path");
function profileForEffort(effort) {
    if (effort < 1.5)
        return "fast";
    if (effort < 2.5)
        return "balanced";
    return "deep";
}
const LOG_CAP = 500;
const execLog = [];
function logExec(entry) {
    execLog.push(entry);
    if (execLog.length > LOG_CAP)
        execLog.splice(0, execLog.length - LOG_CAP);
    const path = process.env.LABSCAN_EXECLOG;
    if (path) {
        try {
            (0, node_fs_1.appendFileSync)(path, JSON.stringify(entry) + "\n");
        }
        catch {
            /* logging is best-effort */
        }
    }
}
function getExecLog() {
    return execLog.slice();
}
const SECRET_HEADER_KEYS = new Set(["authorization", "cookie", "set-cookie", "proxy-authorization", "x-api-key", "x-auth-token"]);
/** Redact credential-like values from a header map (keys normalised). */
function redactHeaders(hs) {
    const headers = {};
    for (const [k, v] of Object.entries(hs || {})) {
        headers[k.toLowerCase()] = SECRET_HEADER_KEYS.has(k.toLowerCase()) ? "[redacted]" : String(v).slice(0, 400);
    }
    return headers;
}
/** Redact credential-like values before anything touches disk. */
function redactEvidence(req) {
    const headers = redactHeaders(req.headers);
    let body = req.body;
    if (body && body.length > 2000)
        body = body.slice(0, 2000) + "…[truncated]";
    if (body && /(pass(word)?|secret|token|api[-_]?key)\s*[:=]/i.test(body))
        body = "[redacted — credential-like content]";
    return { method: req.method, url: req.url, headers, body };
}
function evidencePath() {
    return process.env.LABSCAN_EVIDENCE || "./labscan.evidence.json";
}
const EVIDENCE_CAP = 120;
function saveEvidence(rec, path = evidencePath()) {
    const full = {
        id: "ev-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 7),
        ts: Date.now(),
        ...rec,
        request: rec.request ? redactEvidence(rec.request) : undefined,
        response: rec.response
            ? { status: rec.response.status, headers: redactHeaders(rec.response.headers), bodyExcerpt: (rec.response.bodyExcerpt || "").slice(0, 3000) }
            : undefined,
    };
    try {
        const dir = (0, node_path_1.dirname)(path);
        if (dir && dir !== "." && !(0, node_fs_1.existsSync)(dir))
            (0, node_fs_1.mkdirSync)(dir, { recursive: true });
        const list = (0, node_fs_1.existsSync)(path) ? JSON.parse((0, node_fs_1.readFileSync)(path, "utf8")) : [];
        list.push(full);
        while (list.length > EVIDENCE_CAP)
            list.shift();
        (0, node_fs_1.writeFileSync)(path, JSON.stringify(list, null, 1));
    }
    catch {
        /* evidence is best-effort */
    }
    return full;
}
function loadEvidence(path = evidencePath()) {
    try {
        return (0, node_fs_1.existsSync)(path) ? JSON.parse((0, node_fs_1.readFileSync)(path, "utf8")) : [];
    }
    catch {
        return [];
    }
}
function clearEvidence(path = evidencePath()) {
    try {
        (0, node_fs_1.rmSync)(path, { force: true });
    }
    catch {
        /* ignore */
    }
}
/** Export one finding as a standalone, replayable test-case document. */
function exportTestCase(rec) {
    return JSON.stringify({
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
    }, null, 1);
}
const PROFILE_RANK = { fast: 0, balanced: 1, deep: 2 };
async function runChecks(specs, ctx, opts = {}) {
    const concurrency = Math.max(1, Math.min(8, opts.concurrency ?? 4));
    const engineName = opts.engineName ?? "engine";
    const out = { results: [], ran: 0, skipped: 0, errors: 0 };
    const queue = specs.slice();
    async function worker() {
        for (;;) {
            const spec = queue.shift();
            if (!spec)
                return;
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
                for (const r of results)
                    out.results.push({ ...r, checkId: spec.id, category: spec.category });
                logExec({ ts: Date.now(), engine: engineName, checkId: spec.id, ms, outcome: "ok", detail: `${results.length} result(s)` });
            }
            catch (e) {
                const ms = Date.now() - t0;
                out.errors++;
                logExec({ ts: Date.now(), engine: engineName, checkId: spec.id, ms, outcome: "error", detail: String(e?.message ?? e) });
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
function targetKey(raw) {
    let s = raw.trim().toLowerCase();
    if (!s)
        return "";
    if (!/^https?:\/\//.test(s))
        s = "http://" + s;
    try {
        const u = new URL(s);
        const port = u.port || (u.protocol === "https:" ? "443" : "80");
        return `${u.protocol}//${u.hostname}:${port}`;
    }
    catch {
        return s;
    }
}
/**
 * Authorised-target allowlist. An empty list means "no allowlist configured" —
 * the per-run confirmation governs. When the list is non-empty, mutating
 * engines only run against targets whose key is listed.
 */
function isAuthorisedTarget(rawTarget, allowlist) {
    if (!allowlist || allowlist.length === 0)
        return true;
    const key = targetKey(rawTarget);
    return allowlist.some((t) => targetKey(t) === key);
}
