// JavaScript analysis — shared by SecretHunter, the reverse-engineering
// pipeline and the DOM-XSS engine.
//   * static bundle analysis: endpoints, DOM XSS source/sink mapping,
//     dependency extraction (require / import / dynamic import),
//     dangerous API usage (eval, document.write, postMessage)
//   * dynamic instrumentation: executes a bundle inside an isolated
//     node:vm sandbox with stubbed browser/network globals and records
//     what the code actually touches at runtime (network calls, DOM
//     sinks, storage writes) — runtime behaviour monitoring without a
//     browser. The vm sandbox is an isolation convenience, not a
//     security boundary; only instrument artifacts from targets you are
//     authorised to test.

import { runInNewContext } from "node:vm";
import { huntText, type SecretHit } from "./secretshunter";

export interface DomSinkHit {
  sink: string;
  /** Redacted-ish code excerpt around the sink. */
  snippet: string;
  /** DOM XSS sources that also appear in the same bundle. */
  sources: string[];
}

export interface JsBundleAnalysis {
  name: string;
  bytes: number;
  endpoints: string[];
  secrets: SecretHit[];
  domSinkHits: DomSinkHit[];
  dependencies: string[];
  dangerousApis: string[];
  sourcemapRefs: string[];
  /** True when both DOM sources and sinks are present (attack surface). */
  domXssSurface: boolean;
}

const SINKS: { name: string; re: RegExp }[] = [
  { name: "innerHTML", re: /\.innerHTML\s*=/g },
  { name: "outerHTML", re: /\.outerHTML\s*=/g },
  { name: "document.write", re: /document\.write(?:ln)?\s*\(/g },
  { name: "insertAdjacentHTML", re: /\.insertAdjacentHTML\s*\(/g },
  { name: "eval", re: /\beval\s*\(/g },
  { name: "setTimeout(string)", re: /setTimeout\s*\(\s*["'`]/g },
  { name: "jQuery.html", re: /\.html\s*\(\s*(?!function)/g },
  { name: "location assignment", re: /(?:window\.)?location(?:\.href)?\s*=\s*(?!["'`]https?:\/\/)/g },
  { name: "window.open", re: /window\.open\s*\(/g },
  { name: "script.src", re: /\.src\s*=\s*(?!["'`][^"'`]*\.(?:png|jpe?g|gif|css|svg))/gi },
];

const SOURCES = [
  "location.hash", "location.search", "location.href", "document.URL",
  "document.documentURI", "document.referrer", "document.cookie",
  "postMessage", "localStorage", "sessionStorage",
];

const ENDPOINT_RE = /["'`]((?:https?:)?\/\/[a-z0-9.-]+(?::\d+)?\/[^\s"'`<>]{0,120}|\/api\/[a-z0-9_\-./?=&%]{1,120})["'`]/gi;
const REQUIRE_RE = /require\(\s*["'`]([^"'`]+)["'`]\s*\)/g;
const IMPORT_RE = /(?:import\s+(?:[\w*{},\s]+from\s+)?|import\()\s*["'`]([^"'`]+)["'`]/g;
const MAP_RE = /sourceMappingURL\s*=\s*([^\s*'"<>]+)/gi;

export function analyseJsBundle(code: string, name: string, secretSource?: string): JsBundleAnalysis {
  const endpoints = new Set<string>();
  const dependencies = new Set<string>();
  const sourcemapRefs = new Set<string>();
  const dangerousApis = new Set<string>();
  const domSinkHits: DomSinkHit[] = [];

  let m: RegExpExecArray | null;
  ENDPOINT_RE.lastIndex = 0;
  while ((m = ENDPOINT_RE.exec(code)) !== null && endpoints.size < 60) endpoints.add(m[1].slice(0, 160));
  REQUIRE_RE.lastIndex = 0;
  while ((m = REQUIRE_RE.exec(code)) !== null && dependencies.size < 80) dependencies.add(m[1]);
  IMPORT_RE.lastIndex = 0;
  while ((m = IMPORT_RE.exec(code)) !== null && dependencies.size < 80) dependencies.add(m[1]);
  MAP_RE.lastIndex = 0;
  while ((m = MAP_RE.exec(code)) !== null) sourcemapRefs.add(m[1]);

  for (const s of SINKS) {
    s.re.lastIndex = 0;
    let count = 0;
    while ((m = s.re.exec(code)) !== null && count < 4) {
      count++;
      const snippet = code.slice(Math.max(0, m.index - 50), Math.min(code.length, m.index + m[0].length + 50)).replace(/\s+/g, " ").trim();
      const present = SOURCES.filter((src) => code.includes(src));
      domSinkHits.push({ sink: s.name, snippet: snippet.slice(0, 180), sources: present.slice(0, 6) });
    }
    if (count > 0) dangerousApis.add(s.name);
  }
  if (/postMessage\s*\(/.test(code)) dangerousApis.add("postMessage");
  if (/new\s+Function\s*\(/.test(code)) dangerousApis.add("new Function");

  const domXssSurface = domSinkHits.some((d) => d.sources.length > 0);
  return {
    name,
    bytes: code.length,
    endpoints: [...endpoints],
    secrets: huntText(code, secretSource ?? name),
    domSinkHits: domSinkHits.slice(0, 12),
    dependencies: [...dependencies],
    dangerousApis: [...dangerousApis],
    sourcemapRefs: [...sourcemapRefs],
    domXssSurface,
  };
}

// ---------------------------------------------------------------------------
// Dynamic instrumentation — runtime behaviour monitoring in a vm sandbox
// ---------------------------------------------------------------------------

export interface RuntimeTrace {
  networkCalls: { kind: string; target: string }[];
  sinkCalls: { sink: string; argExcerpt: string }[];
  storageWrites: { store: string; key: string }[];
  errors: string[];
  ranToCompletion: boolean;
  /** Wall time of the instrumented execution. */
  ms: number;
}

/**
 * Execute top-level bundle code in an isolated vm context with stubbed
 * browser globals. Stub calls are recorded instead of performed. A hard
 * timeout (default 1200 ms) stops runaway code. Use only on artifacts
 * from authorised targets — the sandbox is a containment convenience.
 */
export function instrumentJsBundle(code: string, opts: { timeoutMs?: number } = {}): RuntimeTrace {
  const trace: RuntimeTrace = { networkCalls: [], sinkCalls: [], storageWrites: [], errors: [], ranToCompletion: false, ms: 0 };
  const t0 = Date.now();
  const cap = (s: unknown) => String(s ?? "").slice(0, 120);

  const mkStorage = (store: string) => {
    const data = new Map<string, string>();
    return {
      getItem: (k: string) => data.get(String(k)) ?? null,
      setItem: (k: string, v: unknown) => { data.set(String(k), String(v)); trace.storageWrites.push({ store, key: String(k).slice(0, 60) }); },
      removeItem: (k: string) => data.delete(String(k)),
      clear: () => data.clear(),
    };
  };

  const sandbox: Record<string, unknown> = {
    console: { log: () => undefined, warn: () => undefined, error: () => undefined, info: () => undefined },
    setTimeout: (fn: unknown) => { if (typeof fn === "function") { try { (fn as () => void)(); } catch (e) { trace.errors.push("timer:" + cap(e)); } } return 0; },
    clearTimeout: () => undefined,
    setInterval: () => 0,
    clearInterval: () => undefined,
    encodeURIComponent,
    decodeURIComponent,
    JSON,
    Math,
    Date,
    Object,
    Array,
    String,
    Number,
    Boolean,
    RegExp,
    Error,
    Promise,
    fetch: (url: unknown) => {
      trace.networkCalls.push({ kind: "fetch", target: cap(url) });
      return Promise.resolve({ ok: true, status: 200, json: async () => ({}), text: async () => "", headers: { get: () => null } });
    },
    XMLHttpRequest: function () {
      const xhr = {
        open: (_m: unknown, url: unknown) => { trace.networkCalls.push({ kind: "xhr", target: cap(url) }); },
        setRequestHeader: () => undefined,
        send: () => undefined,
        addEventListener: () => undefined,
        readyState: 4, status: 200, responseText: "",
      };
      return xhr;
    },
    localStorage: mkStorage("localStorage"),
    sessionStorage: mkStorage("sessionStorage"),
    navigator: { userAgent: "LabScope-Isolated/1.0", language: "en" },
    location: { href: "http://isolated.invalid/", hash: "", search: "", hostname: "isolated.invalid", protocol: "http:" },
    history: { pushState: () => undefined, replaceState: () => undefined },
    alert: () => undefined,
    confirm: () => true,
    prompt: () => "",
  };

  const sink = (name: string) => (...args: unknown[]) => {
    trace.sinkCalls.push({ sink: name, argExcerpt: cap(args[0]) });
    return args[0];
  };
  const doc = {
    cookie: "",
    domain: "isolated.invalid",
    URL: "http://isolated.invalid/",
    documentURI: "http://isolated.invalid/",
    referrer: "",
    createElement: () => ({ setAttribute: () => undefined, appendChild: () => undefined, style: {} }),
    getElementById: () => null,
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener: () => undefined,
    write: sink("document.write"),
    writeln: sink("document.writeln"),
  };
  sandbox.document = doc;
  sandbox.window = new Proxy({}, {
    get: (_t, p) => {
      if (p in sandbox) return sandbox[p as string];
      return undefined;
    },
    set: (_t, p, v) => {
      sandbox[p as string] = v;
      return true;
    },
  });
  (sandbox as Record<string, unknown>).self = sandbox.window;

  try {
    runInNewContext(code, sandbox, { timeout: opts.timeoutMs ?? 1200, displayErrors: false });
    trace.ranToCompletion = true;
  } catch (e) {
    const msg = String((e as Error)?.message ?? e);
    // Timeout is expected for long-lived UI bundles; still informative.
    trace.errors.push(msg.slice(0, 160));
  }
  trace.ms = Date.now() - t0;
  return trace;
}

/** Extract declared dependencies from a package.json / composer.json body. */
export function extractDeclaredDeps(manifest: string, kind: "npm" | "composer" | "generic" = "generic"): { name: string; version: string }[] {
  try {
    const j = JSON.parse(manifest) as Record<string, unknown>;
    const out: { name: string; version: string }[] = [];
    const buckets = kind === "npm"
      ? ["dependencies", "devDependencies"]
      : kind === "composer"
        ? ["require", "require-dev"]
        : ["dependencies", "devDependencies", "require", "packages"];
    for (const b of buckets) {
      const obj = j[b];
      if (obj && typeof obj === "object") {
        for (const [name, version] of Object.entries(obj as Record<string, unknown>)) {
          out.push({ name, version: String(version).slice(0, 40) });
        }
      }
    }
    return out.slice(0, 300);
  } catch {
    return [];
  }
}
