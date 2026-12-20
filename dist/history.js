"use strict";
// Scan history + same-target cooldown ("scan memory").
// Every completed scan is appended to labscan.history.json on disk so
// LabScope remembers what it ran — including whether credentials were
// cracked — and refuses to re-scan the same target inside the cooldown
// window (default 60s), saving time/energy and sparing the target.
// Passwords are NEVER stored here: only counts, top FAIL titles and a
// cracked/not-cracked flag with the surface label.
Object.defineProperty(exports, "__esModule", { value: true });
exports.historyPath = historyPath;
exports.targetKey = targetKey;
exports.loadHistory = loadHistory;
exports.appendHistory = appendHistory;
exports.lastForTarget = lastForTarget;
exports.cooldownState = cooldownState;
exports.describeLast = describeLast;
exports.clearHistory = clearHistory;
const node_fs_1 = require("node:fs");
const node_path_1 = require("node:path");
function historyPath() {
    return process.env.LABSCAN_HISTORY || (0, node_path_1.join)(process.cwd(), "labscan.history.json");
}
/** Normalise a target string to scheme://host:port so `example.com`,
 *  `http://example.com/` and `https://example.com:443/x` keys differ only
 *  where they genuinely point elsewhere (scheme/port). */
function targetKey(raw) {
    const t = (raw || "").trim().toLowerCase();
    try {
        const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(t) ? t : `http://${t}`);
        const port = u.port || (u.protocol === "https:" ? "443" : "80");
        return `${u.protocol}//${u.hostname}:${port}`;
    }
    catch {
        return t.replace(/\/+$/, "");
    }
}
function saneEntry(o) {
    if (typeof o.ts !== "number" || typeof o.targetKey !== "string")
        return null;
    const c = (o.counts && typeof o.counts === "object" ? o.counts : {});
    const num = (v) => (typeof v === "number" && Number.isFinite(v) ? v : 0);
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
        topFails: Array.isArray(o.topFails) ? o.topFails.filter((x) => typeof x === "string").slice(0, 5).map((x) => x.slice(0, 160)) : [],
        cracked: o.cracked === true,
        crackedDetail: typeof o.crackedDetail === "string" ? o.crackedDetail.slice(0, 200) : "",
        llmMode: typeof o.llmMode === "string" ? o.llmMode.slice(0, 20) : "",
        hackerMode: o.hackerMode === true,
    };
}
function loadHistory(path = historyPath()) {
    try {
        if (!(0, node_fs_1.existsSync)(path))
            return [];
        const raw = JSON.parse((0, node_fs_1.readFileSync)(path, "utf8"));
        if (!Array.isArray(raw))
            return [];
        const out = [];
        for (const e of raw) {
            if (e && typeof e === "object") {
                const s = saneEntry(e);
                if (s)
                    out.push(s);
            }
        }
        return out;
    }
    catch {
        return [];
    }
}
function appendHistory(entry, cap = 200, path = historyPath()) {
    try {
        const h = loadHistory(path);
        h.push(entry);
        (0, node_fs_1.writeFileSync)(path, JSON.stringify(h.slice(-cap), null, 2) + "\n");
    }
    catch { /* history is best-effort memory, never break a scan for it */ }
}
function lastForTarget(key, path = historyPath()) {
    const h = loadHistory(path);
    for (let i = h.length - 1; i >= 0; i--) {
        if (h[i].targetKey === key)
            return h[i];
    }
    return null;
}
/** Is this target inside its post-scan cooldown? cooldownSec <= 0 disables. */
function cooldownState(rawTarget, cooldownSec, now = Date.now(), path = historyPath()) {
    const last = lastForTarget(targetKey(rawTarget), path);
    if (!cooldownSec || cooldownSec <= 0 || !last)
        return { blocked: false, remainingSec: 0, last };
    const remaining = cooldownSec - (now - last.ts) / 1000;
    if (remaining <= 0)
        return { blocked: false, remainingSec: 0, last };
    return { blocked: true, remainingSec: Math.ceil(remaining), last };
}
/** One-line human summary of a remembered run (blocked messages, UI list). */
function describeLast(e) {
    const when = e.date ? e.date.replace("T", " ").slice(0, 16) : "";
    const parts = [
        when,
        `${e.counts.FAIL} FAIL · ${e.counts.WARN} WARN · ${e.counts.PASS} PASS`,
        `${e.durationSec}s`,
        e.cracked ? `cracked: ${e.crackedDetail || "credentials accepted"}` : "not cracked",
    ];
    if (e.topFails[0])
        parts.push(`top: ${e.topFails[0]}`);
    return parts.filter(Boolean).join(" · ");
}
/** Remove the history file entirely (best-effort). */
function clearHistory(path = historyPath()) {
    try {
        (0, node_fs_1.unlinkSync)(path);
    }
    catch {
        /* already gone */
    }
}
