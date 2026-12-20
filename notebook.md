# LabScope — working notebook

> **Rule (user-mandated):** after EVERY completed task, update this notebook: what changed,
> what remains in context, and the current app structure/scaffold — so nothing gets forgotten.

---

## 2026-12-20 — v16.3: terms redesign, AutoHack simplified, settings expansion, scope guard

### What changed (this task)
1. **Terms dialog** — smooth rounded design (32px dialog, 20px inset text panel, fade+scale
   entrance), ONE pill button "I agree →" (arrow = the accept action). Decline path removed.
2. **AutoHack card simplified** — per-run tool chips REMOVED. Mode-only (Off/Focused/
   Aggressive/Full). The **Tools card switches are the single source of truth** for every
   scan AND every autonomous hack (payload `hackTools` + applyHack toolArr mapping deleted).
   **Critical bug fixed:** the client-side DEFAULTS/sanitize never knew the v16.2 keys, so
   tool toggles didn't persist/reload — all 27 tool keys + interface keys now round-trip.
3. **New settings:** custom User-Agent (`userAgent`), request-delay politeness slider
   (`requestDelayMs` 0–500ms), custom scan ports (`scanPorts`), scope allowlist
   (`scanScope`, enforced server-side in /scan AND client-side pre-check), completion
   notification (`notifyDone`, Web Notifications), text size (small/normal/large),
   auto-download format (md/json/both), Danger-zone "Clear app data". CLI: `--ua`,
   `--delay`, `--ports`. net.ts gained `setRequestGap/setUserAgent` applied to EVERY
   request via proxyFetch.
4. New tests: test_config.js (sanitize + gap timing + UA header) → **388/388**.
5. Verified: served script node --check clean + stub boot OK (caught a template-cooking
   regex bug (`\n` cooked to a literal newline) — remember: escapes inside the ui.ts HTML
   template must be DOUBLE-escaped).

### What remains in context
- UI :8790 running this build. Tests 388/388.
- Template-literal escape rule (permanent): in the ui.ts HTML template write `\\n` / `\\/`
  for JS regex/string escapes, or use HTML entities / Unicode chars instead.
- Scope guard reads cfg.scanScope (Settings saved to labscan.config.json); CLI does not
  enforce scope (UI-only guard).

## 2026-12-20 — v16.2: toolchain expansion + interface customisation + first-run terms

### What changed (this task)
1. **13 new toolchain modules** (all real, tested, wired end-to-end; 27 tools on the Tools
   card now): techfingerprint (stack/versions/SRI), certintel (validity/trust/SAN recon),
   tlsdeep (TLS 1.0–1.3 matrix), headerquality (CSP/HSTS/cookie strength), emailsec
   (SPF/DMARC/DKIM/MX + authorised SMTP relay/VRFY probe), dnssecurity (AXFR + open
   resolver, raw DNS packets), serviceexposure (Redis/Memcached/Mongo/ES/MySQL/Postgres/
   VNC/FTP/RDP/NTP-monlist), dirlisting, wellknown (security.txt + robots/sitemap mining),
   openredirect, hostinjection, mixedcontent, errorhandling (stack-trace/debug-page leaks).
   All have injectable seams (fetchLike/dnsLike/smtpLike/tcpProbe/udpProbe/tlsProbe).
   Effort gates: base ≥1, request-heavy ≥1.2, TLS matrix ≥1.5. CLI `--no-<name>` flags.
2. **Spinning loading animation** during scans: `.scan-spin` ring in the progress panel +
   the Scan button icon rotates while running.
3. **Settings → Interface card:** AMOLED black, compact density, reduce motion, header
   auto-collapse toggle, tools-card-starts-open, auto-download .md report, default
   AutoHack mode seg. All persisted in labscan.config.json (sanitizeConfig updated).
4. **First-run Terms dialog** (`#termsDialog`, non-dismissible): research/educational-only
   warning paragraph (owner/redistributors not responsible; own-risk; authorised-only),
   agree persists to localStorage + config.termsAgreed; "View terms of use" in Settings.
5. Verified per the permanent rule: served `<script>` node --check clean + stub-DOM boot
   OK + one real /scan run showed all 10 new pipeline steps. Tests 370/370.

### What remains in context
- UI :8790 running this build. Tests 370/370 (`node tests/run.js`).
- New ScanOptions fields: techFingerprint, headerQuality, mixedContent, errorHandling,
  openRedirect, hostInjection, dirListing, wellKnown, emailSec, dnsSecurity,
  serviceExposure, certIntel, tlsDeep (all default true).
- Emailsec SMTP probe + serviceexposure probes are the only "loud" tools — SMTP probe is
  mutating:true (engine skips it unauthorised); service probes are single-packet read-only.
- README not yet updated with the 13-tool list (noted, low priority).

## 2026-12-20 — HOTFIX: whole UI was dead (one apostrophe), v16.1b

**Symptom:** every control dead on the hosted page. **Root cause:** the v16.0 narrative
reframe wrote `Attacker's view` inside a single-quoted JS string in the ui.ts HTML
template; the template-literal escaping produced a raw `'` in the served inline script →
SyntaxError → the ENTIRE <script> failed to parse → zero handlers bound. tsc cannot catch
this (it never parses JS inside the template string).

**Fix:** typographic apostrophe `Attacker’s` (U+2019) — no escape hazard in any context.
**Verified:** extracted the served <script> → `node --check` clean → executed it against a
stub DOM → init runs to the end, listeners bind. `/`, `/config`, `/payloads` all 200.
UI on :8790 restarted with the fixed build.

**LESSON (permanent):** after ANY edit to strings inside the ui.ts template, extract the
served `<script>` block and `node --check` it — server-side tests and tsc will NOT catch
client syntax errors. Also execute the script (stub DOM) before claiming the UI works.

## 2026-12-20 — Design pass: header collapse, compact cards, settings isolation (v16.1)

### What changed (this task)
1. **Header is now toggle-collapsible** (`#hdrToggle` in the app bar row): one tap folds
   branding (logo, "Material You · Android 15" chip), the Scan/APK switch and the page
   title/subtitle into **one slim row** (logo shrinks 44→32px). Animated via
   `grid-template-rows 1fr↔0fr` (cheap, smooth — no height guessing). Choice persists in
   `localStorage["labscope.hdrCompact"]`. Default = expanded (previous look preserved).
2. **Lag fixes:** removed `backdrop-filter: blur(16px)` from the bottom nav (was repainting
   every scroll frame on phones), `html{scroll-behavior:auto}` + instant `scrollTo(0,0)` on
   view switch (no long smooth-scroll jank), `content-visibility:auto` on Settings/APK cards
   (offscreen cards skip paint). Scroll→compact appbar handler was already rAF-throttled.
3. **Tools card is compact/collapsible:** same tap-header pattern as Settings cards
   (starts folded), plus a live `N/M on` count chip (`#toolsCount`) in the header row.
4. **Report import/export shortened & compact:** import card copy cut to one line
   ("Import a past report — its findings get struck first on authorised targets."),
   status defaults to "No report imported."; export row chips are compact with short
   labels (Copy / .md / .json). Both import + tools cards fold via the SAME generic
   collapse script (selector now `#view-settings .card, #toolsCard, #attackPanel`).
5. **Settings view isolates itself:** the Scan + APK Builder tabs (`#viewSwitch`) hide when
   Settings is the active view; bottom nav (Scan / Settings) is the way back.

### What remains in context
- UI server: `node dist/labscan.js --ui` on **:8790** running this build (restart after every
  build — node caches nothing here but the process serves the dist compiled at start).
- Tests: **288/288** (`node tests/run.js`, auto-discovers `tests/test_*.js`).
- User settings in `labscan.config.json` are the user's standing choices (hackerMode: true,
  maxConfirmed: true, defaultEffort: 3, dark theme, seed #6750A4→ later #A33B3B, timeoutMs
  from UI) — NEVER overwrite them programmatically.
- Pending niceties (not requested, noted so they aren't forgotten): no in-UI indicator when
  header is collapsed (chevron only); export row only shows post-scan (unchanged behaviour).

---

## App structure & scaffold (source of truth)

```
labscan/
├── src/
│   ├── labscan.ts      CLI entry (argparse, multi-target loop, --autohack*, --targets, exit codes)
│   ├── ui.ts           Web UI: inline M3 HTML/CSS/JS template + HTTP server (/scan SSE, /config,
│   │                   /apkbuild, /llm-probe, /proxy-test, /payloads, /download …). Views:
│   │                   view-scan / view-apk / view-settings. Cards fold via .set-head/.set-body.
│   ├── scan.ts         runScan pipeline: recon → HTTP/TLS → ports/UDP → secretHunter →
│   │                   webexploit → apitest → cloudsec → attacks → brute → payloadLab → summary.
│   │                   ScanOptions carries every tool toggle; autoHack maps mode→effort/flags.
│   ├── targets.ts      parseTargets / expandCidr / targetLabel (multi-target scope, caps 64/64//24)
│   ├── attacks.ts      Advanced suite: JWT forge, subdomain takeover, WAF evasion, basic-auth
│   │                   strikes (CheckSpec engine, mutating=true for basic-auth → authorised only)
│   ├── webexploit.ts / apitest.ts / cloudsec.ts / secretshunter.ts / jsanalyse.ts
│   ├── recon (subdomain/paths/whois/udp), net.ts (netx), engine tests, report.ts (md/json,
│   │   "Offensive verdict (attacker's view)" titles)
│   ├── aianalyst.ts    verdict-first chains (VERDICT: PENETRABLE/CRITICAL/WEAK/SOLID)
│   ├── aiattack.ts / researcher.ts (LLM pool + normalizeLlmMode) / hacker.ts (loginTry brute)
│   ├── payloadlab.ts   10 payloads × encodings + 12 inert MALWARE_SIMS
│   ├── apkbuilder.ts   web2apk/zip2apk/html2apk + injectArtifact (INJECT_PAYLOADS=18)
│   ├── reverse.ts / config.ts (loadConfig → labscan.config.json) / proxy / device / anonymity …
├── tests/              test_*.js auto-discovered by tests/run.js (288 checks currently)
├── dist/               tsc output — the deployable (Dockerfile copies it)
├── labscan.config.json USER SETTINGS — preserve (gitignored)
├── labscan-lab/        generated payload-lab artifacts (gitignored)
└── notebook.md         this file
```

**Deploy surface:** `npm run build && npm start` / `node dist/labscan.js --ui` /
`docker build` (Dockerfile + .dockerignore ship dist). README documents CLI + UI + AutoHack.

**Narrative contract (v16):** all output is offensive/verdict-first ("penetrable now",
attacker's view, threat score) while analyst `remediation` fields remain the fix side.
Ethics copy ("Only scan systems you own…") unchanged. Human-in-the-loop = mode+tool picker
(UI AutoHack card / CLI flags) + one-time authorisation; mutating probes never run unauthorised.

**Prior milestones:** v15.2 `6c9d46e` multi-target scanning → v16 `3c44f07` offensive
narrative + attacks.ts + AutoHack → v16.1 (this pass) design: header collapse, compact cards,
settings isolation.

## 2026-12-20 v16.3b — deep debugging + smoke pass (pushed `b03c379`)
- Full test suite 388/388 + tsc clean before and after fixes. Hard smoke matrix: all 20 routes (incl. history clear/serve/manifest/labx/redo-targets), config roundtrip 12/12 (old + new v16.3 keys, both ways), scope guard (out-of-scope target hard-blocked), single/multi/autoHack scans, 3-port custom scan (`--ports 22,80,18080`), malformed body 400s, apkbuild/llm-probe/proxy-test.
- REAL BUG #1 (CLI, latent since v15.2): `--targets <file>` without a positional target printed usage + exit 2 — the usage guard ignored `targetsFile`. Fixed; also `+ args.target` stringified `undefined` into the scope string; typed the opts literal.
- REAL BUG #2 (UI): the Tools card M/N-on count never updated after settings painted toggle `.on` classes (stale "0/27" on load until a click). Recounts on load now.
- CLIENT-SIDE execution checks (beyond tsc/tests): served `<script>` node --check clean + stub-DOM boot clean; duplicate-ID audit of served page clean. Config reset to defaults after smoke mutation (seed #A33B3B + dark theme kept).
- Verdict: CLI legs (`--ports`, `--ua`, `--delay`, `--targets` with `-N` per-target files, `--autohack-focused` banner) all work against live UI server.

## 2026-12-20 GitHub profile + repo cleanup
- Hid 12 repos (made private, reversible): awesome-mcp-servers, best-of-mcp-servers, Chinese-core, Fast-LLM-, effective-waddle, LLM-harness-, Flight-simulator-, Open-LLM-, Social--clone, Chinese-learning, Chess-backend, Chess-Myanmar-. Public surface now = labscan + arena-bridge-rust ("Rust bridge") only (6 repos were already private, untouched).
- Profile filled in: name "San Hla Aung", bio (security tooling engineer / LabScope), location Mandalay. Created profile README repo sanhlaaung006-prog/sanhlaaung006-prog with professional intro, featured-projects table (LabScope + Arena Bridge Rust), stack, working principles.
- labscan About: professional description + 14 topics (security, penetration-testing, vulnerability-scanner, typescript, ai, ...).
- README: added "Statement" section (authorization-first, evidence-grounded, honest-about-limits mission) + authorized-use banner. Pinned repos must be set manually (GitHub API exposes no pins mutation) — user should pin LabScope + Arena Bridge Rust.

## 2026-12-20 Final: workspace cleanup per user request
- User chose: keep toolchains only — local labscan/ working copy deleted after full push (GitHub remains source of truth: https://github.com/sanhlaaung006-prog/labscan, HEAD 3a60767 on main). /tmp smoke artifacts + fixture test server cleaned up. To resume work: `git clone https://github.com/sanhlaaung006-prog/labscan.git && cd labscan && npm install && npm run build`.

## 2026-12-20 v16.4 — LabScope Mobile APK built & attached
- Built a REAL installable Android APK running the full engine on-device: embedded Node.js 22.9 (nodejs-mobile prebuilt, arm64-v8a, sha256-pinned) + 40-line JNI shim (calls node::Start on a Java thread) + WebView UI on 127.0.0.1:8790. Full dist/ bundle (zero npm deps) in assets; extracts on first run.
- Toolchain assembled without root/SDK: Android build-tools r34 + platform-34 zips (aapt2/d8/zipalign/apksigner), zig via pip for the aarch64 cross-compile (compile/link split + -nostdlib keeps shim's UND = node::Start, chdir, mkdir, setenv only — all bionic-safe; zig's dynamic-musl default dragged in 106 risky UND syms incl. statx/copy_file_range — avoided). javac(JDK11, -encoding UTF-8) → d8 → aapt2 link → zipalign → apksigner.
- Verified: apksigner verify ✓ (self-signed sideload key CN=LabScope Mobile, committed apk/labscope-sideload.keystore pass "labscope" for in-place upgrades), aapt2 badging ✓ (io.labscope.mobile v16.4, minSdk 24/target 34, INTERNET, launchable MainActivity), zip entries ✓ (libnode.so 97.8MB deflated, classes.dex, 45 assets), libnode.so exports _ZN4node5StartEiPPc matching shim ✓, usesCleartextTraffic + extractNativeLibs true ✓.
- APK 26.28MB sha256 2c33f7b5...a138 → committed to apk/ + GitHub Release mobile-v16.4 (release asset) + README 📱 download section + scripts/build-mobile-apk.sh (reproducible) + android/ sources.

## 2026-12-20 v16.4.1 — APK launch-crash fix ("keeps stopping" on Redmi)
- ROOT CAUSE: libnode.so DT_NEEDs libc++_shared.so (LLVM C++ runtime — operator new/delete + cxa) and v16.4 did not package it → System.loadLibrary("node") threw UnsatisfiedLinkError on the engine thread → Android's default uncaught handler kills the process → "LabScope keeps stopping" loop. Diagnosed by readelf on libnode's DT_NEEDED (libm/libdl/liblog/libc++_shared/libc) — everything else resolves against bionic.
- FIX: vendored NDK r26d libc++_shared.so (arm64-v8a, 1.8MB, Android 21+, Apache-2.0+LLVM-exception) into android/ndk-libs/ (committed — saves the 668MB NDK download in future builds); Engine.ensureLoaded() loads c++_shared → node → native.
- HARDENING: engine start fully wrapped (Throwable) + default uncaught-exception handler + engine-exit detection — any failure now renders a readable error page (title + full stack trace, also appended to files/boot.log) instead of a crash loop. If the user's device is a 16KB-page kernel (libnode is 4KB-aligned), the page will show the exact dlopen text.
- v16.4.1 APK (versionCode 2, same sideload key → in-place upgrade): 26.8MB, apksigner verify OK, 3 libs in lib/arm64-v8a. Broken v16.4 removed from repo. SHA256 03d7c88a...7f9b4. Build script + READMEs updated.
