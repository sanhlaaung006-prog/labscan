"use strict";
// ---------------------------------------------------------------------------
// Advanced security testing — cloud & infrastructure exposure module.
//
// Passive, GET-only checks (never mutating) against an authorised web target:
// SSRF-to-cloud-metadata, public cloud-storage listings (S3/GCS/Azure/Firebase),
// unauthenticated Kubernetes API, unauthenticated Docker API, and cloud
// credential file exposure. Runs through the shared CheckSpec engine.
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
exports.CLOUDSEC_CHECKS = void 0;
exports.runCloudSec = runCloudSec;
const engine = __importStar(require("./engine"));
async function defaultFetch(url, init = {}) {
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const { proxyFetch } = require("./net");
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), 8000);
    try {
        const res = await proxyFetch(url, { ...init, signal: ctl.signal, redirect: "manual" });
        const headers = {};
        res.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
        const body = (await res.text().catch(() => "")).slice(0, 200_000);
        return { status: res.status, headers, body };
    }
    catch {
        return { status: 0, headers: {}, body: "" };
    }
    finally {
        clearTimeout(t);
    }
}
function fetcherOf(ctx) {
    return ctx.fetchLike ?? defaultFetch;
}
/** Bucket/account name guesses derived from the target host. */
function hostCandidates(baseUrl) {
    try {
        const u = new URL(baseUrl);
        const host = u.hostname;
        const parts = host.split(".");
        const out = new Set();
        out.add(parts[0]);
        if (parts.length > 2)
            out.add(parts.slice(0, -2).join("-"));
        out.add(parts.slice(0, -2).join("."));
        return Array.from(out).filter((x) => /^[a-z0-9][a-z0-9-]{1,62}$/i.test(x));
    }
    catch {
        return [];
    }
}
const METADATA_BODIES = /ami-|instance-id|meta-data\/|computeMetadata|iam\/security-credentials/i;
// ---------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------
const ssrfMetadata = {
    id: "cloud.ssrf.metadata", category: "Cloud & infrastructure", title: "SSRF → cloud metadata",
    async run(ctx) {
        const title = "SSRF → cloud metadata";
        const f = fetcherOf(ctx);
        const params = ["url", "u", "path", "dest", "next", "feed", "image"];
        const out = [];
        for (const p of params) {
            const probe = `${ctx.baseUrl}/?${p}=http://169.254.169.254/latest/meta-data/iam/security-credentials/`;
            const r = await f(probe);
            if (r.status === 200 && METADATA_BODIES.test(r.body)) {
                return [{ sev: "FAIL", title, detail: `parameter "${p}" reflects cloud metadata content (169.254.169.254 reachable through the app) — credential theft risk` }];
            }
        }
        out.push({ sev: "PASS", title, detail: "no parameter returned cloud metadata content (7 parameter shapes probed)" });
        return out;
    },
};
const s3Listing = {
    id: "cloud.s3.listing", category: "Cloud & infrastructure", title: "Public S3 bucket listing",
    async run(ctx) {
        const title = "Public S3 bucket listing";
        const f = fetcherOf(ctx);
        const out = [];
        for (const b of hostCandidates(ctx.baseUrl)) {
            const r = await f(`https://${b}.s3.amazonaws.com/?list-type=2`);
            if (r.status === 200 && /<ListBucketResult|<Key>/i.test(r.body)) {
                return [{ sev: "FAIL", title, detail: `bucket "${b}" lists publicly (S3 ListBucketResult returned)` }];
            }
        }
        out.push({ sev: "PASS", title, detail: "no guessed S3 bucket returned a public listing" });
        return out;
    },
};
const gcsListing = {
    id: "cloud.gcs.listing", category: "Cloud & infrastructure", title: "Public GCS bucket listing",
    async run(ctx) {
        const title = "Public GCS bucket listing";
        const f = fetcherOf(ctx);
        for (const b of hostCandidates(ctx.baseUrl)) {
            const r = await f(`https://storage.googleapis.com/storage/v1/b/${b}/o?maxResults=1`);
            if (r.status === 200 && /"items"\s*:|"kind"\s*:\s*"storage#objects"/i.test(r.body)) {
                return [{ sev: "FAIL", title, detail: `bucket "${b}" lists publicly (GCS objects API returned content)` }];
            }
        }
        return [{ sev: "PASS", title, detail: "no guessed GCS bucket returned a public listing" }];
    },
};
const azureListing = {
    id: "cloud.azure.listing", category: "Cloud & infrastructure", title: "Public Azure blob listing",
    async run(ctx) {
        const title = "Public Azure blob listing";
        const f = fetcherOf(ctx);
        for (const b of hostCandidates(ctx.baseUrl)) {
            const r = await f(`https://${b}.blob.core.windows.net/?restype=container&comp=list`);
            if (r.status === 200 && /<EnumerationResults|<Blob>/i.test(r.body)) {
                return [{ sev: "FAIL", title, detail: `account "${b}" lists publicly (Azure EnumerationResults returned)` }];
            }
        }
        return [{ sev: "PASS", title, detail: "no guessed Azure account returned a public listing" }];
    },
};
const firebaseOpen = {
    id: "cloud.firebase.open", category: "Cloud & infrastructure", title: "Open Firebase database",
    async run(ctx) {
        const title = "Open Firebase database";
        const f = fetcherOf(ctx);
        for (const b of hostCandidates(ctx.baseUrl)) {
            const r = await f(`https://${b}.firebaseio.com/.json`);
            if (r.status === 200 && r.body.trim().startsWith("{")) {
                return [{ sev: "FAIL", title, detail: `project "${b}" returns database content unauthenticated (Firebase rules allow public read)` }];
            }
        }
        return [{ sev: "PASS", title, detail: "no guessed Firebase project returned open database content" }];
    },
};
const k8sApi = {
    id: "cloud.k8s.unauth", category: "Cloud & infrastructure", title: "Unauthenticated Kubernetes API",
    async run(ctx) {
        const title = "Unauthenticated Kubernetes API";
        const f = fetcherOf(ctx);
        const r = await f(`${ctx.baseUrl}/api`);
        if (r.status === 200 && /"kind"\s*:\s*"APIVersions"|"versions"\s*:/i.test(r.body)) {
            return [{ sev: "FAIL", title, detail: "/api answers with APIVersions without authentication — cluster API exposed" }];
        }
        return [{ sev: "PASS", title, detail: "/api does not expose an unauthenticated Kubernetes APIVersions document" }];
    },
};
const dockerApi = {
    id: "cloud.docker.unauth", category: "Cloud & infrastructure", title: "Unauthenticated Docker API",
    async run(ctx) {
        const title = "Unauthenticated Docker API";
        const f = fetcherOf(ctx);
        const r = await f(`${ctx.baseUrl}/containers/json`);
        if (r.status === 200 && /^\s*\[\s*\{/i.test(r.body) && /"Image"\s*:/.test(r.body)) {
            return [{ sev: "FAIL", title, detail: "/containers/json lists containers without authentication — Docker daemon exposed" }];
        }
        return [{ sev: "PASS", title, detail: "/containers/json does not expose an unauthenticated container list" }];
    },
};
const credPaths = {
    id: "cloud.cred.paths", category: "Cloud & infrastructure", title: "Cloud credential file exposure",
    async run(ctx) {
        const title = "Cloud credential file exposure";
        const f = fetcherOf(ctx);
        const paths = [
            ["/.aws/credentials", /\[default\]|aws_access_key_id/i],
            ["/.config/gcloud/application_default_credentials.json", /"client_id"|"refresh_token"|service_account/i],
            ["/.azure/accessTokens.json", /"accessToken"|"refreshToken"/i],
        ];
        const out = [];
        for (const [p, re] of paths) {
            const r = await f(ctx.baseUrl + p);
            if (r.status === 200 && re.test(r.body)) {
                out.push({ sev: "FAIL", title, detail: `${p} served with credential-shaped content` });
            }
        }
        if (!out.length)
            out.push({ sev: "PASS", title, detail: "no cloud credential files served from the web root (3 paths checked)" });
        return out;
    },
};
exports.CLOUDSEC_CHECKS = [
    ssrfMetadata, s3Listing, gcsListing, azureListing, firebaseOpen, k8sApi, dockerApi, credPaths,
];
/** Run the cloud/infrastructure exposure suite through the engine (passive only). */
async function runCloudSec(ctx, opts = {}) {
    const outcome = await engine.runChecks(exports.CLOUDSEC_CHECKS, ctx, {
        authorised: ctx.authorised,
        concurrency: 3,
        engineName: "cloudsec",
    });
    if (opts.onResult)
        for (const r of outcome.results)
            opts.onResult(r);
    return outcome;
}
