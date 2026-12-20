"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.runOperator = runOperator;
const brute_1 = require("./brute");
const wordlists_1 = require("./wordlists");
const DB_PORTS = [3306, 5432, 27017, 6379, 9200, 11211, 1433];
const CLEARTEXT_PORTS = [21, 23, 445, 139];
async function runOperator(r, step, ctx) {
    const S = "Smart operator";
    let actions = 0;
    let forceSmart = false;
    let discoveredLogin = null;
    const fpText = r.findings
        .filter((f) => f.section === "Fingerprint")
        .map((f) => `${f.title} ${f.detail}`)
        .join(" ")
        .toLowerCase();
    // 1) WordPress seen -> the WP chain is high-value even at Lite.
    if (fpText.includes("wordpress")) {
        actions++;
        if (ctx.smartProbesEnabled)
            forceSmart = true;
        r.info(S, "Decision: WordPress chain", ctx.effort < 1.6
            ? "fingerprint shows WordPress — running targeted WP REST/XML-RPC follow-ups even at Lite"
            : "fingerprint shows WordPress — WP REST/XML-RPC follow-ups prioritised");
    }
    // 2) Database ports open -> treat as priority exposure, scope accordingly.
    for (const o of ctx.openPorts) {
        if (!DB_PORTS.includes(o.port))
            continue;
        const existing = r.findings.find((f) => f.title.startsWith(`Port ${o.port}/tcp`));
        actions++;
        const what = `database/service port ${o.port}${o.service ? ` (${o.service})` : ""} is reachable`;
        if (!existing) {
            r.fail(S, `Decision: ${what}`, "restrict to VPN/firewall and audit credentials before anything else");
        }
        else if (existing.sev === "FAIL") {
            r.info(S, `Decision: ${what}`, "already flagged critical — remediate before web-surface testing");
        }
        else {
            r.warn(S, `Decision: ${what}`, `${existing.sev.toLowerCase()} severity so far — escalate: bind to localhost/VPN, audit auth`);
        }
    }
    // 3) Cleartext remote-access ports -> prioritise switching them off.
    const cleartext = ctx.openPorts.filter((o) => CLEARTEXT_PORTS.includes(o.port));
    if (cleartext.length) {
        actions++;
        r.info(S, "Decision: cleartext services first", `${cleartext.map((o) => o.port).join(", ")} open — replacing/disabling cleartext remote access outranks web checks`);
    }
    // 4) Weak TLS -> fix before deeper web testing.
    const tlsBad = r.findings.filter((f) => f.section === "TLS" && (f.sev === "FAIL" || f.sev === "WARN") &&
        /protocol|expired|mismatch|handshake|not fully trusted|no subject/i.test(f.title));
    if (tlsBad.length) {
        actions++;
        r.info(S, "Decision: fix TLS first", tlsBad[0].title + " — rotate/repair the certificate and disable old protocols");
    }
    // 5) IP-literal target with many services -> service-first engagement.
    if (ctx.isIp && ctx.openPorts.length > 4) {
        actions++;
        r.info(S, "Decision: service-first on IP target", `${ctx.openPorts.length} open services — banners/credentials matter more than names; subdomain phase skipped for IPs`);
    }
    // 6) Medium+: map the login surface now (recon only, no credentials).
    //    The Max lab-login phase reuses this exact form instead of searching again.
    if (ctx.baseUrl && ctx.effort >= 1.5) {
        step("smart operator: mapping login surface");
        discoveredLogin = await (0, brute_1.discoverLoginForm)(ctx.baseUrl, null, wordlists_1.LOGIN_PATHS);
        if (discoveredLogin) {
            actions++;
            r.info(S, "Decision: login surface mapped", `${discoveredLogin.url} (fields ${discoveredLogin.userField} / ${discoveredLogin.passField}) — lab-login test will target this form`);
        }
    }
    if (actions === 0) {
        r.info(S, "Operator plan", "no high-value follow-ups triggered; continuing standard checks");
    }
    else {
        r.info(S, "Operator plan complete", `${actions} decision(s) applied`);
    }
    return { actions, forceSmart, discoveredLogin };
}
