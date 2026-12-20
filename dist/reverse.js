"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.analyzeBuffer = analyzeBuffer;
exports.analyzeUrlSample = analyzeUrlSample;
// Automated reverse-engineering triage.
//
// Static analysis (no execution) for artifacts reachable from a target —
// APK/DEX/JAR/ZIP archives, ELF/PE/Mach-O binaries, Java classes, scripts.
// Decides whether a sample is routine or high-interest manual-RE material
// from format, entropy, embedded indicators (URLs, IPs, hardcoded-secret
// patterns, suspicious capability strings) and, for APKs, manifest
// permissions and DEX API references. Downloads honour the proxy layer.
const node_crypto_1 = require("node:crypto");
const node_zlib_1 = require("node:zlib");
const net_1 = require("./net");
function entropy(buf) {
    if (!buf.length)
        return 0;
    const counts = new Uint32Array(256);
    for (const b of buf)
        counts[b]++;
    let e = 0;
    for (const c of counts) {
        if (!c)
            continue;
        const p = c / buf.length;
        e -= p * Math.log2(p);
    }
    return e;
}
function extractStrings(buf) {
    const out = new Set();
    for (const m of buf.toString("latin1").match(/[ -~]{6,}/g) ?? [])
        out.add(m);
    for (const m of buf.toString("utf16le").match(/[ -~]{6,}/g) ?? [])
        out.add(m);
    return [...out];
}
function parseZip(buf) {
    try {
        // find End Of Central Directory (0x06054b50) scanning backwards
        let eocd = -1;
        const start = Math.max(0, buf.length - 65557);
        for (let i = buf.length - 22; i >= start; i--) {
            if (buf.readUInt32LE(i) === 0x06054b50) {
                eocd = i;
                break;
            }
        }
        if (eocd < 0)
            return null;
        const count = buf.readUInt16LE(eocd + 10);
        const cdOffset = buf.readUInt32LE(eocd + 16);
        if (cdOffset >= buf.length)
            return null;
        const entries = [];
        let off = cdOffset;
        for (let i = 0; i < count; i++) {
            if (off + 46 > buf.length || buf.readUInt32LE(off) !== 0x02014b50)
                break;
            const method = buf.readUInt16LE(off + 10);
            const compSize = buf.readUInt32LE(off + 20);
            const uncompSize = buf.readUInt32LE(off + 24);
            const nameLen = buf.readUInt16LE(off + 28);
            const extraLen = buf.readUInt16LE(off + 30);
            const commentLen = buf.readUInt16LE(off + 32);
            const localOffset = buf.readUInt32LE(off + 42);
            const name = buf.subarray(off + 46, off + 46 + nameLen).toString("utf8");
            entries.push({ name, method, compSize, uncompSize, localOffset });
            off += 46 + nameLen + extraLen + commentLen;
        }
        return entries;
    }
    catch {
        return null;
    }
}
function inflateEntry(buf, e) {
    try {
        if (e.localOffset + 30 > buf.length || buf.readUInt32LE(e.localOffset) !== 0x04034b50)
            return null;
        const nameLen = buf.readUInt16LE(e.localOffset + 26);
        const extraLen = buf.readUInt16LE(e.localOffset + 28);
        const dataStart = e.localOffset + 30 + nameLen + extraLen;
        const data = buf.subarray(dataStart, dataStart + e.compSize);
        if (e.method === 0)
            return Buffer.from(data);
        if (e.method === 8)
            return (0, node_zlib_1.inflateRawSync)(data, { maxOutputLength: 32 * 1024 * 1024 });
        return null;
    }
    catch {
        return null;
    }
}
/** Extract strings from a binary AndroidManifest.xml (AXML string pool). */
function axmlStrings(buf) {
    try {
        if (buf.length < 36)
            return [];
        let off = 8;
        if (buf.readUInt16LE(off) !== 0x0001) {
            let found = -1;
            for (let i = 8; i < Math.min(buf.length - 8, 256); i += 2) {
                if (buf.readUInt16LE(i) === 0x0001) {
                    found = i;
                    break;
                }
            }
            if (found < 0)
                return [];
            off = found;
        }
        const headerSize = buf.readUInt16LE(off + 2);
        const stringCount = buf.readUInt32LE(off + 8);
        const flags = buf.readUInt32LE(off + 16);
        const stringsStart = buf.readUInt32LE(off + 20);
        const utf8 = (flags & 0x100) !== 0;
        const out = [];
        for (let i = 0; i < stringCount; i++) {
            const rel = buf.readUInt32LE(off + headerSize + i * 4);
            let pos = off + stringsStart + rel;
            if (pos < 0 || pos >= buf.length)
                continue;
            if (utf8) {
                let b = buf[pos++];
                if (b & 0x80)
                    pos++;
                b = buf[pos++];
                if (b & 0x80)
                    pos++;
                out.push(buf.subarray(pos, pos + b).toString("utf8"));
            }
            else {
                let len = buf.readUInt16LE(pos);
                pos += 2;
                if (len & 0x8000) {
                    len = ((len & 0x7fff) << 16) | buf.readUInt16LE(pos);
                    pos += 2;
                }
                out.push(buf.subarray(pos, pos + len * 2).toString("utf16le"));
            }
        }
        return out;
    }
    catch {
        return [];
    }
}
const SECRET_PATTERNS = [
    { re: /AKIA[0-9A-Z]{16}/, label: "AWS access key id" },
    { re: /ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}/, label: "GitHub token" },
    { re: /BEGIN [A-Z ]*PRIVATE KEY/, label: "embedded private key block" },
    { re: /-----BEGIN OPENSSH PRIVATE KEY-----/, label: "embedded OpenSSH private key" },
    { re: /(api[_-]?key|apikey|secret|passwd|password)\s*[:=]\s*["'][^"'\s]{6,}/i, label: "hardcoded credential assignment" },
    { re: /AIza[0-9A-Za-z_-]{20,}/, label: "Google API key" },
    { re: /xox[baprs]-[A-Za-z0-9-]{10,}/, label: "Slack token" },
];
const SUSPICIOUS = [
    { re: /Runtime;->exec|Ljava\/lang\/ProcessBuilder;/, label: "process execution APIs", high: true },
    { re: /DexClassLoader|PathClassLoader|InMemoryDexClassLoader/, label: "dynamic code loading (DEX)", high: true },
    { re: /SmsManager|TelephonyManager|getDeviceId|getSubscriberId/, label: "SMS / telephony / device-id APIs", high: true },
    { re: /AccessibilityService/, label: "accessibility service abuse surface", high: true },
    { re: /SYSTEM_ALERT_WINDOW|OVERLAY_PERMISSION/, label: "overlay permission (SYSTEM_ALERT_WINDOW)", high: true },
    { re: /android\.permission\.SEND_SMS|android\.permission\.READ_SMS|android\.permission\.RECEIVE_SMS/, label: "SMS permission strings", high: true },
    { re: /installPackage|PackageInstaller|REQUEST_INSTALL_PACKAGES/, label: "package installation APIs", high: true },
    { re: /\/system\/xbin\/su|\/data\/adb\/magisk|Superuser\.apk/, label: "root-binary paths (su/Magisk)", high: true },
    { re: /Cipher;->getInstance|Cipher\.getInstance/, label: "crypto usage (Cipher)", high: false },
    { re: /addJavascriptInterface|loadUrl\(["']javascript:/, label: "WebView JavaScript bridge", high: false },
    { re: /Ljava\/net\/Socket;|Lokhttp3\/|Ljava\/net\/HttpURLConnection;/, label: "network client APIs", high: false },
    { re: /Frida|frida-server|objection|substrate/, label: "hooking-framework references (Frida/Substrate)", high: false },
    { re: /RootBeer|isRooted|checkRoot|goldfish|ranchu/, label: "root/emulator detection checks", high: false },
    { re: /stratum\+tcp:\/\/|stratum\+ssl:\/\/|xmrig|cryptonight|coinhive|hashrate/i, label: "cryptominer patterns", high: true },
    { re: /keylog|screenshotCapture|reverseShell|remoteShell/, label: "remote-access tool (RAT) patterns", high: true },
    { re: /dropperStage|stageTwo|payloadDropper|installPayload|hideIcon|trojanized/, label: "trojan dropper patterns", high: true },
    { re: /LAB-RANSOM-NOTE|\.lab-encrypted|ransom|decrypt.*(bitcoin|btc)/i, label: "ransomware patterns", high: true },
    { re: /keyStrokeCapture|keyboardHook|logKeystrokes|onKeyDownCapture/i, label: "keylogger patterns", high: true },
    { re: /webcamCapture|microphoneTap|screenGrab|clipboardSteal/i, label: "spyware patterns", high: true },
    { re: /propagateToShare|scanNetworkPeers|massMailAll|selfReplicate/i, label: "worm patterns", high: true },
    { re: /botCommandLoop|joinBotnet|c2Channel|ddosFlood/i, label: "botnet C2 patterns", high: true },
    { re: /grabBrowserPasswords|collectWallets|exfilToDrop|credentialStoreDump/i, label: "infostealer patterns", high: true },
    { re: /hideProcess|hookSyscalls|hideFromTaskList|kernelModuleLoad/i, label: "rootkit patterns", high: true },
    { re: /injectAds|browserHijack|searchRedirect/i, label: "adware patterns", high: false },
];
const HIGH_PERMS = new Set([
    "android.permission.SEND_SMS", "android.permission.RECEIVE_SMS", "android.permission.READ_SMS",
    "android.permission.INSTALL_PACKAGES", "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.SYSTEM_ALERT_WINDOW", "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.WRITE_SETTINGS", "android.permission.READ_CONTACTS", "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA", "android.permission.READ_PHONE_STATE",
]);
function detectFormat(buf, name = "", entries = null) {
    const lower = name.toLowerCase();
    if (entries) {
        if (entries.some((e) => e.name === "AndroidManifest.xml"))
            return "APK (Android package)";
        if (lower.endsWith(".jar") || entries.some((e) => e.name === "META-INF/MANIFEST.MF"))
            return "JAR archive";
        return "ZIP archive";
    }
    if (buf.length >= 4 && buf.subarray(0, 4).toString("latin1") === "dex\n")
        return "DEX bytecode";
    if (buf.length >= 4 && buf[0] === 0x7f && buf.subarray(1, 4).toString("latin1") === "ELF") {
        const le = buf[5] !== 2;
        const machine = le ? buf.readUInt16LE(18) : buf.readUInt16BE(18);
        const arch = { 62: "x86-64", 3: "x86", 40: "ARM", 183: "AArch64", 8: "MIPS" }[machine] ?? `machine ${machine}`;
        return `ELF binary (${arch})`;
    }
    if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) {
        try {
            const peOff = buf.readUInt32LE(0x3c);
            const machine = buf.readUInt16LE(peOff + 4);
            const arch = { 0x8664: "x86-64", 0x014c: "x86", 0xaa64: "ARM64", 0x01c0: "ARM" }[machine] ?? `machine 0x${machine.toString(16)}`;
            return `PE executable (${arch})`;
        }
        catch {
            return "PE executable";
        }
    }
    if (buf.length >= 4) {
        const magic = buf.readUInt32BE(0);
        if (magic === 0xfeedface || magic === 0xcefaedfe || magic === 0xfeedfacf || magic === 0xcffaedfe)
            return "Mach-O binary";
        if (magic === 0xcafebabe)
            return lower.endsWith(".class") ? "Java class" : "Mach-O universal / Java class";
    }
    if (buf.subarray(0, 2).toString("latin1") === "#!")
        return "Script";
    const textish = entropy(buf) < 5.5;
    if (textish && !buf.includes(0))
        return "Text / script-like";
    return "Unknown binary";
}
function uniqSorted(values) {
    return [...new Set(values)];
}
function analyzeBuffer(buf, name = "") {
    const sha256 = (0, node_crypto_1.createHash)("sha256").update(buf).digest("hex");
    const ent = entropy(buf);
    const entries = parseZip(buf);
    const entryNames = entries ? entries.map((e) => e.name) : [];
    const notes = [];
    let permissions = [];
    let allStrings;
    if (entries && entries.length) {
        const decompressed = [];
        let total = 0;
        for (const e of entries) {
            if (e.uncompSize > 20 * 1024 * 1024) {
                notes.push(`skipped oversized entry ${e.name}`);
                continue;
            }
            const data = inflateEntry(buf, e);
            if (!data)
                continue;
            total += data.length;
            if (total > 30 * 1024 * 1024) {
                notes.push("analysis capped at 30 MB decompressed");
                break;
            }
            decompressed.push(data);
            if (e.name === "AndroidManifest.xml") {
                const strs = axmlStrings(data);
                permissions = uniqSorted(strs.filter((s2) => s2.startsWith("android.permission.")));
            }
        }
        allStrings = decompressed.length
            ? [...new Set(decompressed.flatMap((b) => extractStrings(b)))]
            : extractStrings(buf);
        if (entryNames.some((n) => n.startsWith("META-INF/") && /\.(RSA|DSA|EC|SF)$/i.test(n))) {
            notes.push("signed archive (META-INF signature present)");
        }
    }
    else {
        allStrings = extractStrings(buf);
    }
    const text = allStrings.join("\n");
    const urls = uniqSorted([...text.matchAll(/https?:\/\/[^\s"'<>()\\]{4,}/g)].map((m) => m[0].replace(/[.,;]+$/, ""))).slice(0, 12);
    const ips = uniqSorted([...text.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)].map((m) => m[0]))
        .filter((ip) => ip.split(".").every((o) => parseInt(o, 10) <= 255)).slice(0, 10);
    const emails = uniqSorted([...text.matchAll(/[\w.+-]+@[\w-]+\.[\w.]+/g)].map((m) => m[0])).slice(0, 8);
    const secrets = SECRET_PATTERNS.filter((sp) => sp.re.test(text)).map((sp) => sp.label);
    const suspiciousHits = SUSPICIOUS.filter((sp) => sp.re.test(text));
    const suspicious = suspiciousHits.map((sp) => sp.label);
    const highSuspicious = suspiciousHits.some((sp) => sp.high);
    const highPerms = permissions.filter((pm) => HIGH_PERMS.has(pm));
    const format = detectFormat(buf, name, entries);
    const highInterest = secrets.length > 0 || highSuspicious || highPerms.length > 0;
    let verdict;
    if (highInterest) {
        const reasons = [];
        if (secrets.length)
            reasons.push(`secret indicator(s): ${secrets.join(", ")}`);
        if (highSuspicious)
            reasons.push("high-risk capability strings present");
        if (highPerms.length)
            reasons.push(`sensitive permissions: ${highPerms.slice(0, 4).join(", ")}`);
        verdict = `High-interest sample — manual reverse engineering recommended (${reasons.join("; ")})`;
    }
    else if (format.startsWith("Unknown")) {
        verdict = "Unknown format — treat as untrusted; manual identification required before any execution";
    }
    else {
        verdict = "Routine triage — no high-risk indicators; deeper RE not required unless behavior suggests otherwise";
    }
    return {
        name,
        format,
        size: buf.length,
        sha256,
        entropy: ent,
        entries: entryNames,
        permissions,
        indicators: { urls, ips, emails, secrets, suspicious },
        stringsCount: allStrings.length,
        highInterest,
        verdict,
        notes,
    };
}
async function downloadCapped(url, capBytes) {
    const res = await (0, net_1.proxyFetch)(url);
    if (!res.ok)
        throw new Error(`HTTP ${res.status}`);
    const body = res.body;
    if (body) {
        const chunks = [];
        let total = 0;
        try {
            for await (const chunk of body) {
                const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
                chunks.push(b);
                total += b.length;
                if (total >= capBytes)
                    break;
            }
            return Buffer.concat(chunks).subarray(0, capBytes);
        }
        catch { /* fall through to arrayBuffer */ }
    }
    const ab = await res.arrayBuffer();
    return Buffer.from(ab).subarray(0, capBytes);
}
async function analyzeUrlSample(url, name, capBytes = 12 * 1024 * 1024) {
    const buf = await downloadCapped(url, capBytes);
    return analyzeBuffer(buf, name);
}
