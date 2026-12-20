#!/usr/bin/env node
"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
// LabScope (TypeScript) — authorised lab/CTF security auditor.
// CLI:  labscan <website|domain|IP> [--effort 1|2|3] [--authorised] ...
// UI:   labscan --ui [--ui=PORT]     clean web interface (default port 8790)
const node_fs_1 = require("node:fs");
const report_1 = require("./report");
const targets_1 = require("./targets");
const scan_1 = require("./scan");
const ui_1 = require("./ui");
const config_1 = require("./config");
const researcher_1 = require("./researcher");
const reverse_1 = require("./reverse");
const proxy_1 = require("./proxy");
const history_1 = require("./history");
const importer_1 = require("./importer");
const node_path_1 = require("node:path");
function usage() {
    return [
        "LabScope — authorised lab/CTF security auditor",
        "",
        "USAGE",
        "  labscan <website|domain|IP> [options]     CLI scan",
        "  labscan --ui [--ui=8790]                  web interface (input bar + effort beside it)",
        "",
        "OPTIONS",
        "  --effort 1|2|3        1 Lite (fast recon, plain-words summary) · 2 Medium ·",
        "                        3 Max (+ subdomain/path/login brute force)   [default: config, else 2; decimals allowed, e.g. 2.4]",
        "  --authorised          confirm you own the target or have written permission",
        "                        (required for brute-force phases at effort 3)",
        "  --brute-login         also try default/lab credentials on the login form",
        "                        (bounded, throttled; needs --authorised)",
        "  --no-brute-login      don't run the lab-login test even if config enables it",
        "  --creds <file>        user:pass per line for --brute-login (else config labLoginCreds)",
        "  --login-url <url>     login form URL (default: <target>/login)",
        "  --user-field <name>   login form username field [username]",
        "  --pass-field <name>   login form password field [password]",
        "  --json <file>         also write JSON report",
        "  --md <file>           also write Markdown report",
        "  --timeout <ms>        per-connection timeout [config, else 900]",
        "  --no-subdomains       Max: skip subdomain brute force (or config)",
        "  --no-paths            Max: skip path discovery (or config)",
        "  --no-whois / --no-tls skip WHOIS+geo lookup / TLS audit (or config)",
        "  --no-deep             skip methods + fingerprint probes (or config)",
        "  --no-exposure         skip verified exposure probes (or config)",
        "  --no-smart-probes     skip smart follow-up probes (or config)",
        "  --active-probes       enable active attack probes at Max (FTP anon, unauth",
        "                        Redis/Elasticsearch, SQL-error/reflection/redirect) [off]",
        "  --proxy-mode <mode>   off|custom|tor-auto anonymity at run start (or config)",
        "  --proxy-url <url>     socks5:// or http:// proxy URL for custom mode",
        "  --tor                 shortcut for --proxy-mode tor-auto",
        "  --no-reverse          skip automated RE triage of artifacts (or config)",
        "  --targets <file>       scan many targets at once (one per line; commas work too)",
        "  --autohack             autonomous hacker run: --autohack (full) | --autohack-focused |",
        "                         --autohack-aggressive — requires --authorised (human-in-the-loop)",
        "  --no-webexploit / --no-apitest / --no-secrethunter / --no-cloudsec / --no-payloadlab",
        "                         skip individual offensive-security modules",
        "  --analyze <file>      reverse-engineering triage of a local file, then exit",
        "  --analyze-url <url>   RE triage of a remote sample (honours proxy flags)",
        "  --import-report <f>   attack mode: LabScope JSON/Markdown/text report to target its findings",
        "  --doh-url <url>       DNS-over-HTTPS endpoint for proxy-mode DNS (or config/env)",
        "  --lab-login-max <n>   cap lab-login attempts per run, 10-250 (or config)",
        "  --llm                 coordinate with a keyless LLM researcher endpoint after the scan",
        "  --llm-url <tpl>       keyless LLM endpoint, {prompt} GET template or .../chat/completions (or config)",
        "  --llm-mode <m>        auto|lead|coordinate|scan LLM task (default auto from config):",
        "                        auto=all (lead when FAILs/Attack, else coordinate) \u00b7 lead=LLM plans the",
        "                        attack chain, LabScope executes matched strikes (needs --authorised)",
        "                        coordinate=collaborate with the built-in AI \u00b7 scan=vuln review only",
        "  --hacker              full hacker mode: reuse every credential/result found on all",
        "                        surfaces + strike services/web, time-boxed ~50s (needs --authorised)",
        "  --no-hacker           disable full hacker mode (or config)",
        "  CONFIG                labscan.config.json in the working directory (or",
        "                        $LABSCAN_CONFIG) sets defaults; UI Settings edits it.",
        "  -h, --help            this help",
        "",
        "EXAMPLES",
        "  labscan example.com --effort 1",
        "  labscan https://lab.local:8443 --effort 2",
        "  labscan ctf.local --effort 3 --authorised --brute-login",
        "  labscan --ui",
    ].join("\n");
}
function parseArgs(argv) {
    const cfg = (0, config_1.loadConfig)(); // file defaults; explicit flags below override
    const a = {
        effort: cfg.defaultEffort, authorised: false, bruteLogin: cfg.labLoginEnabled,
        userField: cfg.labLoginUserField, passField: cfg.labLoginPassField, timeoutMs: cfg.timeoutMs,
        subdomains: cfg.subdomains, paths: cfg.paths,
        whois: cfg.whoisGeo, tls: cfg.tlsAudit, deepHttp: cfg.deepHttp,
        exposureProbes: cfg.exposureProbes, smartProbes: cfg.smartProbes, activeProbes: cfg.activeProbes, udp: cfg.udpScan,
        webexploit: true, apitest: true, secretHunter: true, cloudSec: true, payloadLab: true, attacks: true, autoHack: undefined,
        techFingerprint: true, headerQuality: true, mixedContent: true, errorHandling: true,
        openRedirect: true, hostInjection: true, dirListing: true, wellKnown: true,
        emailSec: true, dnsSecurity: true, serviceExposure: true, certIntel: true, tlsDeep: true,
        reverse: cfg.reverseEngineering, proxyMode: cfg.proxyMode, proxyUrl: cfg.proxyUrl,
        dohUrl: cfg.dohUrl, labLoginMax: cfg.labLoginMaxAttempts, aiAttack: cfg.aiAttack, llmResearch: cfg.llmResearch, llmEndpoint: cfg.llmEndpoint, llmMode: cfg.llmMode, hackerMode: cfg.hackerMode,
        ui: false, uiPort: 8790,
    };
    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        const next = () => argv[++i] ?? "";
        switch (arg) {
            case "-h":
            case "--help":
                console.log(usage());
                process.exit(0);
                break;
            case "--effort": {
                const ev = parseFloat(next());
                a.effort = Number.isNaN(ev) ? a.effort : Math.round(Math.min(3, Math.max(1, ev)) * 100) / 100;
                break;
            }
            case "--authorised":
            case "--authorized":
                a.authorised = true;
                break;
            case "--brute-login":
                a.bruteLogin = true;
                break;
            case "--no-brute-login":
                a.bruteLogin = false;
                break;
            case "--no-ai-attack":
                a.aiAttack = false;
                break;
            case "--llm":
                a.llmResearch = true;
                break;
            case "--no-llm":
                a.llmResearch = false;
                break;
            case "--hacker":
                a.hackerMode = true;
                break;
            case "--no-hacker":
                a.hackerMode = false;
                break;
            case "--llm-url":
                a.llmEndpoint = next();
                break;
            case "--llm-mode": {
                const v = next().trim().toLowerCase();
                if (!["auto", "lead", "coordinate", "scan"].includes(v)) {
                    console.error(`invalid --llm-mode: ${v} (auto|lead|coordinate|scan)`);
                    process.exit(2);
                }
                a.llmMode = v;
                a.llmResearch = true;
                break;
            }
            case "--creds":
                a.credsFile = next();
                break;
            case "--login-url":
                a.loginUrl = next();
                break;
            case "--user-field":
                a.userField = next();
                break;
            case "--pass-field":
                a.passField = next();
                break;
            case "--json":
                a.json = next();
                break;
            case "--md":
                a.md = next();
                break;
            case "--timeout":
                a.timeoutMs = parseInt(next(), 10) || a.timeoutMs;
                break;
            case "--no-subdomains":
                a.subdomains = false;
                break;
            case "--subdomains":
                a.subdomains = true;
                break;
            case "--no-paths":
                a.paths = false;
                break;
            case "--paths":
                a.paths = true;
                break;
            case "--no-whois":
                a.whois = false;
                break;
            case "--whois":
                a.whois = true;
                break;
            case "--no-tls":
                a.tls = false;
                break;
            case "--tls":
                a.tls = true;
                break;
            case "--no-deep":
                a.deepHttp = false;
                break;
            case "--deep":
                a.deepHttp = true;
                break;
            case "--no-exposure":
                a.exposureProbes = false;
                break;
            case "--exposure":
                a.exposureProbes = true;
                break;
            case "--no-smart-probes":
                a.smartProbes = false;
                break;
            case "--smart-probes":
                a.smartProbes = true;
                break;
            case "--active-probes":
                a.activeProbes = true;
                break;
            case "--no-active-probes":
                a.activeProbes = false;
                break;
            case "--proxy-mode":
                a.proxyMode = next();
                break;
            case "--proxy-url":
                a.proxyUrl = next();
                break;
            case "--tor":
                a.proxyMode = "tor-auto";
                break;
            case "--targets":
                a.targetsFile = next();
                break;
            case "--autohack":
                a.autoHack = "full";
                break;
            case "--autohack-focused":
                a.autoHack = "focused";
                break;
            case "--autohack-aggressive":
                a.autoHack = "aggressive";
                break;
            case "--no-techfingerprint":
                a.techFingerprint = false;
                break;
            case "--no-headerquality":
                a.headerQuality = false;
                break;
            case "--no-mixedcontent":
                a.mixedContent = false;
                break;
            case "--no-errorhandling":
                a.errorHandling = false;
                break;
            case "--no-openredirect":
                a.openRedirect = false;
                break;
            case "--no-hostinjection":
                a.hostInjection = false;
                break;
            case "--no-dirlisting":
                a.dirListing = false;
                break;
            case "--no-wellknown":
                a.wellKnown = false;
                break;
            case "--no-emailsec":
                a.emailSec = false;
                break;
            case "--no-dnssecurity":
                a.dnsSecurity = false;
                break;
            case "--no-serviceexposure":
                a.serviceExposure = false;
                break;
            case "--no-certintel":
                a.certIntel = false;
                break;
            case "--no-tlsdeep":
                a.tlsDeep = false;
                break;
            case "--ua":
                a.ua = next();
                break;
            case "--delay":
                a.delayMs = parseInt(next() || "0", 10);
                break;
            case "--ports":
                a.ports = next();
                break;
            case "--no-webexploit":
                a.webexploit = false;
                break;
            case "--no-apitest":
                a.apitest = false;
                break;
            case "--no-secrethunter":
                a.secretHunter = false;
                break;
            case "--no-cloudsec":
                a.cloudSec = false;
                break;
            case "--no-payloadlab":
                a.payloadLab = false;
                break;
            case "--no-reverse":
                a.reverse = false;
                break;
            case "--reverse":
                a.reverse = true;
                break;
            case "--analyze":
                a.analyzeFile = next();
                break;
            case "--analyze-url":
                a.analyzeUrl = next();
                break;
            case "--import-report":
                a.importReport = next();
                break;
            case "--doh-url":
                a.dohUrl = next();
                break;
            case "--lab-login-max":
                a.labLoginMax = parseInt(next(), 10);
                break;
            case "--no-udp":
                a.udp = false;
                break;
            case "--udp":
                a.udp = true;
                break;
            case "--ui":
                a.ui = true;
                break;
            default:
                if (arg.startsWith("--ui=")) {
                    a.ui = true;
                    const p = parseInt(arg.slice(5), 10);
                    if (!Number.isNaN(p) && p > 0)
                        a.uiPort = p;
                }
                else if (arg.startsWith("--effort=")) {
                    {
                        const ev = parseFloat(arg.slice(9));
                        a.effort = Number.isNaN(ev) ? a.effort : Math.round(Math.min(3, Math.max(1, ev)) * 100) / 100;
                    }
                }
                else if (arg.startsWith("--doh-url=")) {
                    a.dohUrl = arg.slice(10);
                }
                else if (arg.startsWith("--lab-login-max=")) {
                    a.labLoginMax = parseInt(arg.slice(16), 10);
                }
                else if (arg.startsWith("--llm-url=")) {
                    a.llmEndpoint = arg.slice(10);
                }
                else if (arg.startsWith("--llm-mode=")) {
                    const v = arg.slice(11).trim().toLowerCase();
                    if (!["auto", "lead", "coordinate", "scan"].includes(v)) {
                        console.error(`invalid --llm-mode: ${v} (auto|lead|coordinate|scan)`);
                        process.exit(2);
                    }
                    a.llmMode = v;
                    a.llmResearch = true;
                }
                else if (arg.startsWith("--import-report=")) {
                    a.importReport = arg.slice(16);
                }
                else if (arg.startsWith("--analyze-url=")) {
                    a.analyzeUrl = arg.slice(14);
                }
                else if (arg.startsWith("--analyze=")) {
                    a.analyzeFile = arg.slice(10);
                }
                else if (arg.startsWith("--")) {
                    console.error(`unknown option: ${arg}`);
                    process.exit(2);
                }
                else if (!a.target) {
                    a.target = arg;
                }
                else {
                    console.error(`unexpected argument: ${arg}`);
                    process.exit(2);
                }
        }
    }
    return a;
}
function printReAnalysis(a, jsonFile) {
    console.log(`Reverse engineering triage — ${a.name}`);
    console.log(`Format: ${a.format} · ${a.size} bytes · sha256 ${a.sha256}`);
    console.log(`Entropy: ${a.entropy.toFixed(2)} · Strings: ${a.stringsCount}`);
    if (a.entries.length)
        console.log(`Entries (${a.entries.length}): ${a.entries.slice(0, 12).join(", ")}`);
    if (a.permissions.length)
        console.log(`Permissions: ${a.permissions.join(", ")}`);
    if (a.indicators.urls.length)
        console.log(`URLs: ${a.indicators.urls.join(" \u00b7 ")}`);
    if (a.indicators.ips.length)
        console.log(`IPs: ${a.indicators.ips.join(", ")}`);
    if (a.indicators.emails.length)
        console.log(`Emails: ${a.indicators.emails.join(", ")}`);
    if (a.indicators.secrets.length)
        console.log(`Secret indicators: ${a.indicators.secrets.join(" \u00b7 ")}`);
    if (a.indicators.suspicious.length)
        console.log(`Capability strings: ${a.indicators.suspicious.join(" \u00b7 ")}`);
    for (const n of a.notes)
        console.log(`Note: ${n}`);
    console.log(`Verdict: ${a.verdict}`);
    if (jsonFile) {
        (0, node_fs_1.writeFileSync)(jsonFile, JSON.stringify(a, null, 2));
        console.error(`\u25b8 JSON: ${jsonFile}`);
    }
}
async function main() {
    const args = parseArgs(process.argv.slice(2));
    if (args.ui) {
        (0, ui_1.startUi)(args.uiPort);
        return;
    }
    if (args.analyzeFile) {
        let buf;
        try {
            buf = (0, node_fs_1.readFileSync)(args.analyzeFile);
        }
        catch (e) {
            console.error(`cannot read --analyze file ${args.analyzeFile}: ${e.message ?? e}`);
            process.exit(2);
        }
        if (buf.length > 64 * 1024 * 1024) {
            console.error("file too large for triage (64 MB cap)");
            process.exit(2);
        }
        const a = (0, reverse_1.analyzeBuffer)(buf, (0, node_path_1.basename)(args.analyzeFile));
        printReAnalysis(a, args.json);
        process.exit(a.highInterest ? 1 : 0);
    }
    if (args.analyzeUrl) {
        const pm = (["off", "custom", "tor-auto"].includes(args.proxyMode) ? args.proxyMode : "off");
        if (pm !== "off") {
            const px = await (0, proxy_1.ensureProxy)({ mode: pm, url: args.proxyUrl || undefined });
            console.error(px.ok ? `▸ proxy: ${px.detail}` : `▸ proxy failed — running direct: ${px.detail}`);
        }
        let a;
        try {
            const u = new URL(args.analyzeUrl);
            const nm = u.pathname.split("/").filter(Boolean).pop() || "remote-sample";
            a = await (0, reverse_1.analyzeUrlSample)(args.analyzeUrl, nm);
        }
        catch (e) {
            console.error(`cannot fetch --analyze-url ${args.analyzeUrl}: ${e?.message ?? e}`);
            process.exit(2);
        }
        printReAnalysis(a, args.json);
        process.exit(a.highInterest ? 1 : 0);
    }
    let importedFindings;
    if (args.importReport) {
        try {
            const parsed = (0, importer_1.parseReportText)((0, node_fs_1.readFileSync)(args.importReport, "utf8"));
            importedFindings = parsed.findings;
            if (!args.target && parsed.target)
                args.target = parsed.target;
            console.error(`\u25b8 imported ${parsed.findings.length} findings from ${args.importReport}`);
        }
        catch (e) {
            console.error(`cannot read --import-report ${args.importReport}: ${e?.message ?? e}`);
            process.exit(2);
        }
    }
    if (!args.target && !args.targetsFile) {
        console.error(usage());
        process.exit(2);
    }
    const cfg = (0, config_1.loadConfig)();
    let credsText = cfg.labLoginCreds || undefined;
    if (args.credsFile) {
        try {
            credsText = (0, node_fs_1.readFileSync)(args.credsFile, "utf8");
        }
        catch (e) {
            console.error(`cannot read --creds file ${args.credsFile}: ${e.message ?? e}`);
            process.exit(2);
        }
    }
    const opts = {
        target: args.target ?? "",
        effort: args.effort,
        authorised: args.authorised,
        bruteLogin: args.bruteLogin,
        credsText,
        loginUrl: args.loginUrl || cfg.labLoginUrl || undefined,
        userField: args.userField,
        passField: args.passField,
        timeoutMs: args.timeoutMs,
        subdomains: args.subdomains,
        paths: args.paths,
        webexploit: args.webexploit, apitest: args.apitest, secretHunter: args.secretHunter,
        cloudSec: args.cloudSec, payloadLab: args.payloadLab, attacks: args.attacks, autoHack: args.autoHack,
        techFingerprint: args.techFingerprint, headerQuality: args.headerQuality, mixedContent: args.mixedContent,
        errorHandling: args.errorHandling, openRedirect: args.openRedirect, hostInjection: args.hostInjection,
        dirListing: args.dirListing, wellKnown: args.wellKnown, emailSec: args.emailSec,
        dnsSecurity: args.dnsSecurity, serviceExposure: args.serviceExposure, certIntel: args.certIntel, tlsDeep: args.tlsDeep,
        userAgent: args.ua || undefined,
        requestDelayMs: Number.isNaN(args.delayMs) ? undefined : args.delayMs,
        ports: args.ports ? args.ports.split(",").map((x) => parseInt(x.trim(), 10)).filter((n) => !Number.isNaN(n) && n > 0 && n < 65536) : undefined,
        whois: args.whois,
        tls: args.tls,
        deepHttp: args.deepHttp,
        exposureProbes: args.exposureProbes,
        smartProbes: args.smartProbes,
        activeProbes: args.activeProbes,
        udp: args.udp,
        reverse: args.reverse,
        proxyMode: (["off", "custom", "tor-auto"].includes(args.proxyMode) ? args.proxyMode : "off"),
        proxyUrl: args.proxyUrl,
        importedFindings,
        dohUrl: args.dohUrl || undefined,
        labLoginMax: Number.isNaN(args.labLoginMax) ? undefined : Math.min(250, Math.max(10, args.labLoginMax)),
        aiAttack: args.aiAttack,
        llmResearch: args.llmResearch,
        llmEndpoint: args.llmEndpoint || undefined,
        llmEndpoints: cfg.llmEndpoints,
        llmNextIndex: cfg.llmNextIndex,
        llmMode: (0, researcher_1.normalizeLlmMode)(args.llmMode),
        hackerMode: args.hackerMode,
    };
    if (opts.autoHack) {
        if (!opts.authorised && !opts.hackerMode) {
            console.error("Autonomous hack requires --authorised (human-in-the-loop gate). Re-run with --authorised to confirm you own the target.");
            process.exit(2);
        }
        opts.effort = opts.autoHack === "focused" ? 2.2 : opts.autoHack === "aggressive" ? 2.6 : 3;
        opts.activeProbes = true;
        opts.aiAttack = true;
        if (opts.autoHack !== "focused")
            opts.hackerMode = true;
        console.error(`\u25b8 AUTONOMOUS HACK (${opts.autoHack}) \u2014 kill chain: recon \u2192 attack surface \u2192 exploitation \u2192 credential strikes \u2192 verdict`);
    }
    const coolCfg = cfg.scanCooldownSec;
    const parsedT = (0, targets_1.parseTargets)(args.targetsFile ? (0, node_fs_1.readFileSync)(args.targetsFile, "utf8") + "\n" + (args.target ?? "") : (args.target ?? ""));
    for (const note of parsedT.notes)
        console.error(`▸ ${note}`);
    for (const rej of parsedT.rejected)
        console.error(`▸ rejected: ${rej.raw} — ${rej.note}`);
    if (!parsedT.targets.length) {
        console.error("No valid targets — enter URLs, domains, IPs or CIDR ranges (comma-separated, one per line, or --targets <file>).");
        process.exit(2);
    }
    const multi = parsedT.targets.length > 1;
    let worstCode = 0;
    for (let ti = 0; ti < parsedT.targets.length; ti++) {
        const one = parsedT.targets[ti];
        if (multi)
            console.error(`\n▸ [${ti + 1}/${parsedT.targets.length}] ${one}`);
        const coolNow = (0, history_1.cooldownState)(one, coolCfg);
        if (coolNow.blocked && coolNow.last) {
            if (!multi) {
                console.error(`Blocked by scan memory: ${one} finished ${Math.max(0, Math.round((Date.now() - coolNow.last.ts) / 1000))}s ago \u2014 same-target cooldown is ${coolCfg}s (saves time/energy; set scanCooldownSec=0 in labscan.config.json to disable).`);
                console.error(`Last run: ${(0, history_1.describeLast)(coolNow.last)}`);
                process.exit(2);
            }
            console.error(`▸ skipped ${one} — cooldown`);
            continue;
        }
        const t0 = Date.now();
        const r = new report_1.Report();
        const code = await (0, scan_1.runScan)({ ...opts, target: one }, r, (m) => console.error(`▸ ${multi ? `[${ti + 1}/${parsedT.targets.length}] ` : ""}${m}`));
        const color = !!process.stdout.isTTY && !process.env.NO_COLOR;
        console.log(r.toText(color));
        if (r.researcherText) {
            console.log(`\n== LLM researcher (${(0, researcher_1.llmModeLabel)((0, researcher_1.normalizeLlmMode)(r.researcherMode || args.llmMode))} \u00b7 keyless endpoint ${r.researcherEndpoint}, ${(r.researcherMs / 1000).toFixed(1)}s) ==`);
            console.log(r.researcherText);
        }
        const t = (0, scan_1.parseTarget)(one);
        const meta = {
            target: t.display,
            host: t.host,
            effort: args.effort,
            effortName: (0, scan_1.effortName)(args.effort),
            authorised: args.authorised,
            date: new Date().toISOString(),
            durationSec: Math.round((Date.now() - t0) / 100) / 10,
        };
        if (args.json) {
            const jsonPath = multi ? args.json.replace(/\.json$/i, "") + `-${ti + 1}.json` : args.json;
            (0, node_fs_1.writeFileSync)(jsonPath, r.toJSON(meta));
            console.error(`▸ JSON report: ${jsonPath}`);
        }
        if (args.md) {
            const mdPath = multi ? args.md.replace(/\.md$/i, "") + `-${ti + 1}.md` : args.md;
            (0, node_fs_1.writeFileSync)(mdPath, r.toMarkdown(meta));
            console.error(`▸ Markdown report: ${mdPath}`);
        }
        console.error(`▸ done in ${((Date.now() - t0) / 1000).toFixed(1)}s`);
        worstCode = Math.max(worstCode, code);
    }
    process.exit(worstCode);
}
main().catch((e) => {
    console.error("fatal:", e);
    process.exit(1);
});
