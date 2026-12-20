"use strict";
// ---------------------------------------------------------------------------
// AI offensive analyst — deterministic finding-to-chain reasoning.
//
// Consumes the scan's findings and produces: prioritised exploit chains
// (finding → chain rules), smart next actions (self-decision list), and
// plain-language lines that merge into the Smart analysis summary. Pure
// library — no I/O, unit-tested in isolation.
// ---------------------------------------------------------------------------
Object.defineProperty(exports, "__esModule", { value: true });
exports.analyse = analyse;
const RULES = [
    {
        id: "chain.credential-replay",
        name: "Credential replay chain",
        needs: [
            [/credential|password|passwd|secret|token|api[_-]?key|bearer/i],
            [/login|auth|brute|admin|panel|session/i],
        ],
        confidence: "high",
        steps: [
            "Collect every credential surfaced by scans (JS leaks, config files, brute-force hits).",
            "Replay them against each discovered login surface (web, admin panels, API auth).",
            "Escalate any accepted pair by enumerating its accessible resources.",
        ],
        impact: "Account takeover on any surface reusing the leaked/weak credentials.",
        verify: "Replay one pair against one login in an authorised run — acceptance is the proof.",
        remediation: "Rotate the exposed credentials, enforce MFA, remove secrets from client-side code.",
    },
    {
        id: "chain.datastore-takeover",
        name: "Data-store takeover chain",
        needs: [
            [/sql[ -]?injection|sqli|union select|database error|syntax error/i],
            [/postgres|mysql|mongo|redis|elasticsearch|memcached|database|db[_ ]?conn/i],
        ],
        confidence: "high",
        steps: [
            "Confirm the injection point with a differential/error-based proof.",
            "Map schema via UNION or error messages; pull the connection context next to it.",
            "Attempt read then write with the store's own exposed interface (Redis/ES/DB ports).",
        ],
        impact: "Full read/write of the backing data store, possible host access via store features.",
        verify: "Extract one schema/row through the confirmed injection in an authorised run.",
        remediation: "Parameterise every query, rotate DB credentials, restrict store ports to private nets.",
    },
    {
        id: "chain.source-disclosure",
        name: "Source/secret disclosure chain",
        needs: [
            [/\.git|\.env|\.svn|\.hg|backup|\.bak|source map|sourcecode|directory listing/i],
        ],
        confidence: "high",
        steps: [
            "Download the exposed tree/config and reconstruct application source.",
            "Run SecretHunter on everything recovered (keys, tokens, connection strings).",
            "Feed found secrets into the credential-replay chain and map hidden routes from source.",
        ],
        impact: "Complete application knowledge plus any embedded credentials.",
        verify: "Confirm one non-public file (commit object, env var) is readable without auth.",
        remediation: "Remove the exposed paths from the web root, block dotfiles at the edge, rotate every key found.",
    },
    {
        id: "chain.idor-privesc",
        name: "Horizontal privilege-escalation chain",
        needs: [
            [/IDOR|BOLA|idor|object reference|\/api\/user\/1|user\/\{?id/i],
        ],
        confidence: "medium",
        steps: [
            "Enumerate object ids reachable with the low-privilege token.",
            "Swap ids across users and record every response that returns foreign data.",
            "Repeat on write endpoints to prove state-changing cross-tenant access.",
        ],
        impact: "Read/modify other users' data without authentication bypass.",
        verify: "One id swap returning another user's object is the proof.",
        remediation: "Enforce per-object authorisation server-side; stop trusting client-supplied ids.",
    },
    {
        id: "chain.cloud-credential-theft",
        name: "Cloud credential-theft chain",
        needs: [
            [/SSRF|169\.254\.169\.254|cloud metadata|metadata service/i],
        ],
        confidence: "high",
        steps: [
            "Point the SSRF sink at the metadata service and pull IAM role credentials.",
            "Use the role keys against the cloud API (STS get-caller-identity first).",
            "Enumerate owned resources: buckets, snapshots, functions.",
        ],
        impact: "Cloud account compromise via the instance role.",
        verify: "Metadata role document retrieved through the app's own request path.",
        remediation: "Block metadata access from the app (IMDSv2 hop limit 1), patch the SSRF sink.",
    },
    {
        id: "chain.session-hijack",
        name: "Session hijack chain",
        needs: [
            [/xss|cross[- ]?site scripting|reflected|javascript:/i],
            [/cookie|session|auth|token/i],
        ],
        confidence: "medium",
        steps: [
            "Confirm the XSS payload executes in a victim-origin page.",
            "Harvest session cookies lacking HttpOnly (or force actions as the victim).",
            "Replay the captured session from a clean client.",
        ],
        impact: "Full account actions as the victim user.",
        verify: "One alert/DOM marker firing in the target origin proves execution.",
        remediation: "Output-encode all reflections, set HttpOnly/SameSite cookies, deploy a CSP.",
    },
    {
        id: "chain.trojanised-build",
        name: "Trojanised-build chain",
        needs: [
            [/artifact|APK|injected|beacon|payload|reverse engineering|labscan_inject/i],
        ],
        confidence: "medium",
        steps: [
            "Treat every recovered artifact as hostile and run RE triage on it.",
            "Map injected payloads to their C2/beacon surfaces (all lab-only here).",
            "Verify detections fire (AV/EDR/YARA) before shipping any build pipeline fix.",
        ],
        impact: "A poisoned build reaches users with attacker-controlled code.",
        verify: "Injected markers re-detected from the output artifact (RE self-test).",
        remediation: "Sign builds, verify provenance, scan pipeline outputs with the detection corpus.",
    },
    {
        id: "chain.schema-takeover",
        name: "GraphQL schema-takeover chain",
        needs: [
            [/graphql|__typename|introspection|__schema/i],
        ],
        confidence: "medium",
        steps: [
            "Pull the full schema via introspection (or field-error probing if disabled).",
            "Map mutations with object-level auth gaps (IDOR-shaped fields).",
            "Batch sensitive reads stripped of depth limits to bypass naive rate controls.",
        ],
        impact: "Complete data graph exposure plus possible write access to mutations.",
        verify: "One introspection dump or one cross-object mutation succeeding.",
        remediation: "Disable introspection in production, authorise per-field, cap query cost.",
    },
    {
        id: "chain.token-replay",
        name: "Token-replay chain",
        needs: [
            [/jwt|bearer|refresh[_-]?token|access[_-]?token/i],
        ],
        confidence: "medium",
        steps: [
            "Validate algorithm/claims (alg=none, weak HMAC, missing exp).",
            "Replay the token against every API surface, including stale refresh tokens.",
            "Escalate by editing identity claims if signatures are weak.",
        ],
        impact: "Forged or replayed identity across API surfaces.",
        verify: "One accepted request carrying a tampered/stale token.",
        remediation: "Pin signing algorithms, short expiries, server-side revocation.",
    },
    {
        id: "chain.phishing-relay",
        name: "Phishing-relay chain",
        needs: [
            [/open relay|smtp|mail relay|sendmail/i],
        ],
        confidence: "low",
        steps: [
            "Confirm relay status with a lab mailbox as sender and receiver.",
            "Map allowed sender domains and rate limits.",
            "Report to the mail operator with the exact relay evidence.",
        ],
        impact: "Attacker mail trusted as coming from the target's infrastructure.",
        verify: "One lab message relayed to a lab mailbox.",
        remediation: "Require auth for submission, publish SPF/DKIM/DMARC, disable open relay.",
    },
];
function matches(hay, groups) {
    return groups.every((g) => g.some((re) => re.test(hay)));
}
function analyse(findings) {
    const hay = findings.map((f) => `${f.section} ${f.title} ${f.detail ?? ""}`).join("\n");
    const fails = findings.filter((f) => String(f.sev).toUpperCase() === "FAIL").length;
    const warns = findings.filter((f) => String(f.sev).toUpperCase() === "WARN").length;
    const risk = Math.min(100, fails * 20 + warns * 4);
    const grade = risk >= 75 ? "Critical" : risk >= 50 ? "High" : risk >= 25 ? "Moderate" : "Low";
    const chains = [];
    for (const r of RULES) {
        if (matches(hay, r.needs)) {
            chains.push({
                id: r.id, name: r.name, confidence: r.confidence,
                steps: r.steps, impact: r.impact, verify: r.verify, remediation: r.remediation,
            });
        }
    }
    const nextActions = [];
    if (chains.length) {
        nextActions.push(`Execute the ${chains.length} planned chain${chains.length === 1 ? "" : "s"} in an authorised Max run (or CLI --hacker) — highest confidence first.`);
        nextActions.push("Download this report (JSON) and re-import it after patching — every fix gets re-verified.");
    }
    if (/credential|password|secret|token|api[_-]?key/i.test(hay))
        nextActions.push("Rotate every exposed credential before re-testing — treat all listed secrets as compromised.");
    if (/xss|sqli|sql[ -]?injection|ssrf|traversal/i.test(hay))
        nextActions.push("Patch the injection findings first; they unlock the chains above more reliably than brute force.");
    if (/\.git|\.env|backup/i.test(hay))
        nextActions.push("Pull the exposed .git/.env content offline now — SecretHunter output lists every embedded key.");
    if (!chains.length && fails === 0)
        nextActions.push("No exploitable chain assembled from this run — widen effort or import an old report to direct the strikes.");
    if (!chains.length && fails > 0)
        nextActions.push("FAILs exist but no chain rule matched — review them manually and re-run with the report import.");
    const lines = [];
    if (chains.length) {
        lines.push(`VERDICT: PENETRABLE — ${chains.length} attack chain${chains.length === 1 ? "" : "s"} assembled (${chains.map((c) => c.name.toLowerCase()).slice(0, 3).join(", ")}${chains.length > 3 ? `, +${chains.length - 3} more` : ""}).`);
        const top = chains[0];
        lines.push(`Entry move: ${top.steps[0].charAt(0).toLowerCase() + top.steps[0].slice(1)}`);
        lines.push(`Payoff if it lands: ${top.impact}`);
    }
    else if (fails > 0) {
        lines.push(`VERDICT: CRITICAL weaknesses present (${fails} exploitable finding${fails === 1 ? "" : "s"}) but no chain auto-assembled — manual exploitation is likely feasible.`);
    }
    else if (warns > 0) {
        lines.push(`VERDICT: WEAK — nothing directly penetrable yet, but ${warns} chained weakness${warns === 1 ? "" : "es"} give an attacker a path to work.`);
    }
    else {
        lines.push("VERDICT: SOLID — nothing penetrable from this run; the target resisted every probe.");
    }
    if (nextActions.length)
        lines.push(`Next move (attacker): ${nextActions[0].charAt(0).toLowerCase() + nextActions[0].slice(1)}`);
    return { risk, grade, chains, nextActions, lines };
}
