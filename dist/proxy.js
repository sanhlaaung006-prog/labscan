"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.stopProxy = stopProxy;
exports.ensureProxy = ensureProxy;
// Automatic anonymity layer: custom proxy (SOCKS5/HTTP) or auto-started Tor.
//
// ensureProxy() is called at the start of every scan when the mode is not
// "off". "tor-auto" reuses a running Tor SOCKS listener on 127.0.0.1:9150
// if present, otherwise spawns the `tor` binary (when installed) and waits
// for its SOCKS port. On failure the scan continues direct but warns loudly
// that identity is NOT covered — it never silently pretends otherwise.
const node_child_process_1 = require("node:child_process");
const node_net_1 = __importDefault(require("node:net"));
const node_path_1 = require("node:path");
const node_os_1 = require("node:os");
const net_1 = require("./net");
const device_1 = require("./device");
const TOR_PORT = 9150;
let torChild = null;
let exitHookRegistered = false;
function sleep(ms) {
    return new Promise((r) => setTimeout(r, ms));
}
function tryPort(port, timeoutMs = 500) {
    return new Promise((resolve) => {
        const s = node_net_1.default.createConnection({ host: "127.0.0.1", port });
        const done = (v) => {
            try {
                s.destroy();
            }
            catch { /* ignore */ }
            resolve(v);
        };
        s.setTimeout(timeoutMs, () => done(false));
        s.once("connect", () => done(true));
        s.once("error", () => done(false));
    });
}
async function waitForPort(port, timeoutMs) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        if (await tryPort(port, 600))
            return true;
        await sleep(300);
    }
    return false;
}
function stopProxy() {
    (0, net_1.setProxy)(null);
    if (torChild) {
        try {
            torChild.kill();
        }
        catch { /* ignore */ }
        torChild = null;
    }
}
async function ensureProxy(req) {
    if (req.mode === "off") {
        (0, net_1.setProxy)(null);
        return { ok: true, detail: "proxy off — direct connection" };
    }
    if (req.mode === "custom") {
        const url = (req.url ?? "").trim();
        if (!url) {
            (0, net_1.setProxy)(null);
            return { ok: false, detail: "custom proxy selected but no proxy URL configured (Settings → Anonymity) — running direct" };
        }
        if ((0, net_1.setProxy)(url)) {
            return { ok: true, detail: `routing via ${(0, net_1.maskedProxyUrl)()}`, effectiveUrl: url };
        }
        (0, net_1.setProxy)(null);
        return { ok: false, detail: "invalid proxy URL (use socks5://host:port or http://host:port) — running direct" };
    }
    // tor-auto
    const torUrl = `socks5://127.0.0.1:${TOR_PORT}`;
    if (await tryPort(TOR_PORT, 700)) {
        (0, net_1.setProxy)(torUrl);
        return { ok: true, detail: "using existing Tor SOCKS listener on 127.0.0.1:9150", effectiveUrl: torUrl };
    }
    const caps = (0, device_1.getCapabilities)();
    const torBin = caps.tools.tor;
    if (!torBin) {
        (0, net_1.setProxy)(null);
        return { ok: false, detail: "Tor not installed — install it (Termux: pkg install tor · Debian/Ubuntu: apt install tor) or set a custom proxy in Settings — running direct" };
    }
    if (!torChild) {
        const dataDir = (0, node_path_1.join)((0, node_os_1.tmpdir)(), "labscan-tor");
        try {
            torChild = (0, node_child_process_1.spawn)(torBin, ["--SocksPort", `127.0.0.1:${TOR_PORT}`, "--DataDirectory", dataDir], { stdio: "ignore" });
        }
        catch (e) {
            (0, net_1.setProxy)(null);
            return { ok: false, detail: `failed to start Tor (${String(e?.message ?? e).slice(0, 80)}) — running direct` };
        }
        torChild.on("error", () => { torChild = null; });
        if (!exitHookRegistered) {
            exitHookRegistered = true;
            process.once("exit", () => { try {
                torChild?.kill();
            }
            catch { /* ignore */ } });
        }
    }
    if (await waitForPort(TOR_PORT, 25000)) {
        (0, net_1.setProxy)(torUrl);
        return { ok: true, detail: "Tor auto-started on 127.0.0.1:9150 — target sees a Tor exit node, not this device", effectiveUrl: torUrl };
    }
    try {
        torChild?.kill();
    }
    catch { /* ignore */ }
    torChild = null;
    (0, net_1.setProxy)(null);
    return { ok: false, detail: "Tor SOCKS port did not open within 25s (bootstrap may be blocked) — running direct, identity NOT covered" };
}
