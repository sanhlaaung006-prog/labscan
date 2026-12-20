"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.getCapabilities = getCapabilities;
// Device capability detection.
//
// Detects whether LabScope is running somewhere packet-level techniques are
// possible (rooted Android/Termux, uid 0, or external tools like nmap /
// tcpdump present) and reports a mode:
//   "packet"            -> privileged techniques available (raw-capable
//                          external tools, SNMP/UDP packet crafts, SYN scan)
//   "non-root-fallback" -> automatically use non-root techniques only
//                          (TCP connect scan, connected-UDP probes, banners)
// Detection is deliberately conservative and purely local: filesystem paths
// for su/Magisk, uid, Termux environment, and PATH lookup for tools.
const node_fs_1 = require("node:fs");
const SU_SIGNALS = [
    "/system/bin/su",
    "/system/xbin/su",
    "/sbin/su",
    "/sbin/.magisk",
    "/data/adb/magisk",
    "/data/adb/ksu",
    "/data/adb/ap",
    "/system/app/Superuser.apk",
    "/system/app/SuperSU.apk",
];
const TOOL_NAMES = ["nmap", "tcpdump", "tshark", "hping3", "arp-scan", "ping", "su", "tor", "ssh"];
function findTool(name) {
    const dirs = new Set();
    const pathEnv = process.env.PATH ?? "";
    for (const d of pathEnv.split(":"))
        if (d)
            dirs.add(d);
    if (process.env.PREFIX)
        dirs.add(`${process.env.PREFIX}/bin`);
    for (const d of ["/usr/bin", "/usr/local/bin", "/bin", "/data/data/com.termux/files/usr/bin"])
        dirs.add(d);
    for (const dir of dirs) {
        const full = `${dir}/${name}`;
        try {
            (0, node_fs_1.accessSync)(full, node_fs_1.constants.X_OK);
            return full;
        }
        catch { /* keep looking */ }
    }
    return null;
}
let cached = null;
function getCapabilities() {
    if (cached)
        return cached;
    const uid = typeof process.getuid === "function" ? process.getuid() : -1;
    const isAndroid = !!process.env.TERMUX_VERSION ||
        (process.env.PREFIX ?? "").includes("com.termux") ||
        (0, node_fs_1.existsSync)("/system/build.prop");
    const rootedSignals = SU_SIGNALS.filter((sig) => (0, node_fs_1.existsSync)(sig));
    const rooted = rootedSignals.length > 0;
    const privileged = uid === 0 || rooted;
    const tools = {};
    for (const t of TOOL_NAMES)
        tools[t] = findTool(t);
    const hasPacketTool = !!(tools.nmap || tools.tcpdump || tools.tshark || tools.hping3);
    const packetLevel = privileged || hasPacketTool;
    const platform = isAndroid ? "android-termux" : process.platform;
    const parts = [`platform: ${platform}`];
    parts.push(`uid: ${uid}`);
    if (isAndroid)
        parts.push(rooted ? `rooted (signals: ${rootedSignals.join(", ")})` : "not rooted (no su/Magisk signals)");
    else if (uid === 0)
        parts.push("running as root");
    const foundTools = Object.entries(tools).filter(([, v]) => v).map(([k]) => k);
    parts.push(foundTools.length ? `tools: ${foundTools.join(", ")}` : "no external packet tools found");
    parts.push(packetLevel
        ? "packet-level techniques enabled"
        : "non-root fallback: TCP-connect + connected-UDP techniques only");
    cached = {
        platform,
        isAndroid,
        rooted,
        uid,
        privileged,
        packetLevel,
        mode: packetLevel ? "packet" : "non-root-fallback",
        detail: parts.join(" · "),
        tools,
    };
    return cached;
}
