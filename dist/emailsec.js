"use strict";
// ---------------------------------------------------------------------------
// Email security — SPF/DMARC/DKIM policy depth, MX inventory, and an
// authorised-only SMTP enumeration/relay probe (mutating check, engine-gated).
// DNS lookups via node:dns (injectable for tests).
// ---------------------------------------------------------------------------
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
exports.EMAILSEC_CHECKS = void 0;
exports.runEmailSec = runEmailSec;
const engine = __importStar(require("./engine"));
function domainOf(ctx) {
    if (ctx.domain)
        return ctx.domain.replace(/\.$/, "");
    try {
        return new URL(ctx.baseUrl).hostname.replace(/\.$/, "");
    }
    catch {
        return ctx.target.replace(/\.$/, "");
    }
}
function defaultDns() {
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const dns = require("node:dns").promises;
    return {
        resolveTxt: (n) => dns.resolveTxt(n),
        resolveMx: (n) => dns.resolveMx(n),
    };
}
function defaultSmtp(host, port) {
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const net = require("node:net");
    return new Promise((resolve, reject) => {
        const sock = net.connect({ host, port });
        let buf = "";
        const t = setTimeout(() => { sock.destroy(); reject(new Error("smtp timeout")); }, 6000);
        sock.on("data", (d) => { buf += d.toString("utf8"); });
        sock.on("error", (e) => { clearTimeout(t); reject(e); });
        let ready = false;
        sock.on("data", () => {
            if (!ready && /220[ -]/.test(buf)) {
                ready = true;
                clearTimeout(t);
                resolve({
                    send(line) {
                        return new Promise((res) => {
                            const before = buf.length;
                            const onData = (d) => {
                                buf += d.toString("utf8");
                                const chunk = buf.slice(before);
                                if (/^\d{3}[ -]/m.test(chunk) || chunk.length > 200) {
                                    sock.off("data", onData);
                                    res(chunk);
                                }
                            };
                            sock.on("data", onData);
                            if (line === null) {
                                sock.end();
                                res("");
                                return;
                            }
                            sock.write(line + "\r\n");
                            setTimeout(() => { sock.off("data", onData); res(buf.slice(before)); }, 2500);
                        });
                    },
                    close() { sock.end(); },
                });
            }
        });
        setTimeout(() => { if (!ready) {
            clearTimeout(t);
            sock.destroy();
            reject(new Error("no banner"));
        } }, 6000);
    });
}
function txtOf(ctx) { return ctx.dnsLike ?? defaultDns(); }
const spfCheck = {
    id: "email.spf",
    category: "Email security",
    title: "SPF policy",
    async run(ctx) {
        const d = domainOf(ctx);
        try {
            const txts = (await txtOf(ctx).resolveTxt(d)).map((r) => r.join("")).filter((t) => /v=spf1/i.test(t));
            if (!txts.length)
                return [{ sev: "WARN", title: "SPF policy", detail: `no SPF record on ${d} — anyone can send mail claiming to be this domain` }];
            const spf = txts[0];
            if (/\+all|\?all|\*all/i.test(spf))
                return [{ sev: "WARN", title: "SPF policy", detail: `weak SPF policy (${spf.slice(0, 90)}) — +all/?all/*all permits spoofed senders` }];
            return [{ sev: "PASS", title: "SPF policy", detail: `SPF present with restrictive include/all: ${spf.slice(0, 90)}` }];
        }
        catch (e) {
            const msg = String(e);
            if (/ENODATA|ENOTFOUND|NXDOMAIN/i.test(msg))
                return [{ sev: "WARN", title: "SPF policy", detail: `no SPF record on ${d} — anyone can send mail claiming to be this domain` }];
            return [{ sev: "INFO", title: "SPF policy", detail: `TXT lookup for ${d} failed (${msg.slice(0, 40)})` }];
        }
    },
};
const dmarcCheck = {
    id: "email.dmarc",
    category: "Email security",
    title: "DMARC policy",
    async run(ctx) {
        const d = domainOf(ctx);
        try {
            const txts = (await txtOf(ctx).resolveTxt(`_dmarc.${d}`)).map((r) => r.join("")).filter((t) => /v=DMARC1/i.test(t));
            if (!txts.length)
                return [{ sev: "WARN", title: "DMARC policy", detail: `no DMARC record at _dmarc.${d} — no domain-level anti-spoofing policy` }];
            const rec = txts[0];
            const p = /\bp=(none|quarantine|reject)/i.exec(rec);
            const policy = p ? p[1].toLowerCase() : "none";
            if (policy === "none")
                return [{ sev: "WARN", title: "DMARC policy", detail: `DMARC present but p=none (monitor only) — spoofed mail is not blocked` }];
            return [{ sev: "PASS", title: "DMARC policy", detail: `DMARC p=${policy}${/\brua=/i.test(rec) ? " with aggregate reporting" : ""}` }];
        }
        catch (e) {
            const msg = String(e);
            if (/ENODATA|ENOTFOUND|NXDOMAIN/i.test(msg))
                return [{ sev: "WARN", title: "DMARC policy", detail: `no DMARC record at _dmarc.${d} — no domain-level anti-spoofing policy` }];
            return [{ sev: "INFO", title: "DMARC policy", detail: `TXT lookup for _dmarc.${d} failed (${msg.slice(0, 40)})` }];
        }
    },
};
const dkimCheck = {
    id: "email.dkim",
    category: "Email security",
    title: "DKIM selectors",
    async run(ctx) {
        const d = domainOf(ctx);
        const selectors = ["default", "google", "selector1", "selector2", "k1", "mail", "dkim", "s1", "s2"];
        const found = [];
        for (const s of selectors) {
            try {
                const txts = (await txtOf(ctx).resolveTxt(`${s}._domainkey.${d}`)).map((r) => r.join(""));
                if (txts.some((t) => /v=DKIM1|p=/i.test(t)))
                    found.push(s);
            }
            catch { /* NXDOMAIN expected */ }
        }
        if (found.length)
            return [{ sev: "PASS", title: "DKIM selectors", detail: `DKIM keys found for selector(s): ${found.join(", ")}` }];
        return [{ sev: "INFO", title: "DKIM selectors", detail: `no DKIM key found across ${selectors.length} common selectors (publishing may use custom selectors)` }];
    },
};
const mxCheck = {
    id: "email.mx",
    category: "Email security",
    title: "MX inventory",
    async run(ctx) {
        const d = domainOf(ctx);
        try {
            const mx = await txtOf(ctx).resolveMx(d);
            if (!mx.length)
                return [{ sev: "INFO", title: "MX inventory", detail: `no MX records for ${d} — domain does not receive mail` }];
            const hosts = mx.slice().sort((a, b) => a.priority - b.priority).map((m) => m.exchange);
            const risky = hosts.filter((h) => /localhost|invalid|\b0\.0\.0\.0\b/i.test(h));
            const out = [{ sev: "INFO", title: "MX inventory", detail: `receivers: ${hosts.slice(0, 5).join(", ")}${hosts.length > 5 ? `, +${hosts.length - 5} more` : ""}` }];
            if (risky.length)
                out.push({ sev: "WARN", title: "MX inventory", detail: `suspicious MX hosts: ${risky.join(", ")}` });
            return out;
        }
        catch {
            return [{ sev: "INFO", title: "MX inventory", detail: `MX lookup for ${d} failed` }];
        }
    },
};
const smtpProbe = {
    id: "email.smtp-probe",
    category: "Email security",
    title: "SMTP enumeration & relay",
    mutating: true, // sends SMTP verbs — authorised runs only
    async run(ctx) {
        if (!ctx.smtpLike)
            return [{ sev: "INFO", title: "SMTP enumeration & relay", detail: "SMTP probe needs a live target host — skipped in this context" }];
        const d = domainOf(ctx);
        let mxHost = d;
        try {
            const mx = await txtOf(ctx).resolveMx(d);
            if (mx.length)
                mxHost = mx.sort((a, b) => a.priority - b.priority)[0].exchange;
        }
        catch { /* fall back to apex */ }
        try {
            const smtp = await (ctx.smtpLike ?? defaultSmtp)(mxHost, 25);
            const out = [];
            const ehlo = await smtp.send(`EHLO labscan.lab`);
            if (/250/i.test(ehlo))
                out.push({ sev: "INFO", title: "SMTP verbs", detail: `EHLO accepted on ${mxHost}:25 — ${ehlo.split("\n").filter((l) => /250-/i.test(l)).slice(0, 3).map((l) => l.trim().replace(/^250-?\s*/, "")).join(", ") || "no capabilities listed"}` });
            const vrfy = await smtp.send("VRFY root");
            if (/^25[02]/m.test(vrfy))
                out.push({ sev: "WARN", title: "SMTP VRFY enabled", detail: "VRFY confirms mailbox existence — user enumeration via SMTP" });
            const relay = await smtp.send("MAIL FROM:<probe@lab.test>");
            if (/^250/m.test(relay)) {
                const rcpt = await smtp.send("RCPT TO:<probe@external.test>");
                if (/^25[01]/m.test(rcpt))
                    out.push({ sev: "FAIL", title: "Open mail relay", detail: `${mxHost} accepted RCPT TO for an external domain — open relay: spam/phishing from your IP` });
                else
                    out.push({ sev: "PASS", title: "Open mail relay", detail: "server refused external RCPT — not an open relay" });
            }
            await smtp.send(null);
            if (!out.length)
                out.push({ sev: "PASS", title: "SMTP enumeration & relay", detail: "SMTP probe completed with no weaknesses" });
            return out;
        }
        catch (e) {
            return [{ sev: "INFO", title: "SMTP enumeration & relay", detail: `SMTP probe failed: ${String(e).slice(0, 80)}` }];
        }
    },
};
exports.EMAILSEC_CHECKS = [spfCheck, dmarcCheck, dkimCheck, mxCheck, smtpProbe];
async function runEmailSec(ctx, opts = {}) {
    const outcome = await engine.runChecks(exports.EMAILSEC_CHECKS, ctx, {
        authorised: ctx.authorised, concurrency: 2, engineName: "emailsec",
    });
    if (opts.onResult)
        for (const r of outcome.results)
            opts.onResult(r);
    return outcome;
}
