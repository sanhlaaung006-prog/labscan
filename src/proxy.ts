// Automatic anonymity layer: custom proxy (SOCKS5/HTTP) or auto-started Tor.
//
// ensureProxy() is called at the start of every scan when the mode is not
// "off". "tor-auto" reuses a running Tor SOCKS listener on 127.0.0.1:9150
// if present, otherwise spawns the `tor` binary (when installed) and waits
// for its SOCKS port. On failure the scan continues direct but warns loudly
// that identity is NOT covered — it never silently pretends otherwise.
import { spawn, type ChildProcess } from "node:child_process";
import net from "node:net";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { setProxy, maskedProxyUrl } from "./net";
import { getCapabilities } from "./device";

export type ProxyMode = "off" | "custom" | "tor-auto";

export interface ProxyRequest {
  mode: ProxyMode;
  url?: string;
}

const TOR_PORT = 9150;
let torChild: ChildProcess | null = null;
let exitHookRegistered = false;

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

function tryPort(port: number, timeoutMs = 500): Promise<boolean> {
  return new Promise((resolve) => {
    const s = net.createConnection({ host: "127.0.0.1", port });
    const done = (v: boolean) => {
      try { s.destroy(); } catch { /* ignore */ }
      resolve(v);
    };
    s.setTimeout(timeoutMs, () => done(false));
    s.once("connect", () => done(true));
    s.once("error", () => done(false));
  });
}

async function waitForPort(port: number, timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await tryPort(port, 600)) return true;
    await sleep(300);
  }
  return false;
}

export function stopProxy(): void {
  setProxy(null);
  if (torChild) {
    try { torChild.kill(); } catch { /* ignore */ }
    torChild = null;
  }
}

export async function ensureProxy(req: ProxyRequest): Promise<{ ok: boolean; detail: string; effectiveUrl?: string }> {
  if (req.mode === "off") {
    setProxy(null);
    return { ok: true, detail: "proxy off — direct connection" };
  }
  if (req.mode === "custom") {
    const url = (req.url ?? "").trim();
    if (!url) {
      setProxy(null);
      return { ok: false, detail: "custom proxy selected but no proxy URL configured (Settings → Anonymity) — running direct" };
    }
    if (setProxy(url)) {
      return { ok: true, detail: `routing via ${maskedProxyUrl()}`, effectiveUrl: url };
    }
    setProxy(null);
    return { ok: false, detail: "invalid proxy URL (use socks5://host:port or http://host:port) — running direct" };
  }
  // tor-auto
  const torUrl = `socks5://127.0.0.1:${TOR_PORT}`;
  if (await tryPort(TOR_PORT, 700)) {
    setProxy(torUrl);
    return { ok: true, detail: "using existing Tor SOCKS listener on 127.0.0.1:9150", effectiveUrl: torUrl };
  }
  const caps = getCapabilities();
  const torBin = caps.tools.tor;
  if (!torBin) {
    setProxy(null);
    return { ok: false, detail: "Tor not installed — install it (Termux: pkg install tor · Debian/Ubuntu: apt install tor) or set a custom proxy in Settings — running direct" };
  }
  if (!torChild) {
    const dataDir = join(tmpdir(), "labscan-tor");
    try {
      torChild = spawn(torBin, ["--SocksPort", `127.0.0.1:${TOR_PORT}`, "--DataDirectory", dataDir], { stdio: "ignore" });
    } catch (e) {
      setProxy(null);
      return { ok: false, detail: `failed to start Tor (${String((e as Error)?.message ?? e).slice(0, 80)}) — running direct` };
    }
    torChild.on("error", () => { torChild = null; });
    if (!exitHookRegistered) {
      exitHookRegistered = true;
      process.once("exit", () => { try { torChild?.kill(); } catch { /* ignore */ } });
    }
  }
  if (await waitForPort(TOR_PORT, 25000)) {
    setProxy(torUrl);
    return { ok: true, detail: "Tor auto-started on 127.0.0.1:9150 — target sees a Tor exit node, not this device", effectiveUrl: torUrl };
  }
  try { torChild?.kill(); } catch { /* ignore */ }
  torChild = null;
  setProxy(null);
  return { ok: false, detail: "Tor SOCKS port did not open within 25s (bootstrap may be blocked) — running direct, identity NOT covered" };
}
