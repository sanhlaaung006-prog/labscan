# LabScope (TypeScript)

Authorised lab/CTF security auditor for a **website, domain, or IP** you own
or are authorised to test. Paste a target, pick an effort level, get a
colour-coded report: DNS records, WHOIS, open ports + banners, HTTP security
headers, cookies, TLS certificate audit — and at effort 3, gated brute-force
phases (subdomains, paths, lab login credentials).

> ⚠️ **Authorized research use only.** Scan only systems you own or have explicit written permission to test.

## Statement

LabScope is built on a simple principle: powerful security research tooling must be **authorization-first, evidence-grounded, and honest about its limits**. Every capability — from the 13 WSTG/NIST-mapped tools to the autonomous AI kill chain — is designed for lab-authorized testing, defensive research, and education. The AI analyst grounds every claim in real findings and reports "no evidence" when it has none; mutating probes stay gated behind explicit authorization; the report layer traces evidence end to end. The goal is a single workbench that takes a security researcher from first contact to a defensible report — fast, tested, and without fabricated noise.

## 📱 Mobile (Android)

**[⬇️ Download LabScope Mobile APK](apk/LabScope-mobile-v16.4.1-arm64.apk)** — tap to install, full scanner on your phone.

The APK runs the **complete LabScope engine on-device** (embedded Node.js 22.9
via nodejs-mobile) with the full web UI — scanner, AI analyst, 13 tools,
reports. arm64-v8a · Android 7.0+ · 26 MB. See [apk/README.md](apk/README.md)
for install steps, checksums, and honest signing/architecture notes.
Rebuild it from source with `bash scripts/build-mobile-apk.sh`.

## Zero-dependency core

Zero runtime dependencies — Node.js built-ins only (DNS, TCP, TLS, fetch).
Compiles in ~2 seconds, runs anywhere Node ≥ 18 runs — including the
[Android APK](apk/README.md) above.

## What's new in v15 (offensive security expansion)

### v15 completion — payload lab, cloud testing, AI analyst, malware-sim injector

- **Payload laboratory** (`payloadlab.ts`) — canonical SQLi/XSS/SSRF/LFI/CMDi test payloads × 6
  encodings (base64, hex, unicode, double-base64, reverse) with guaranteed round-trip, plus
  5 WAF-evasion variants per payload (case-mixing, SQL comments, JS concat, unicode, URL encode),
  each with a provable decoder. `buildLabPackage()` writes the corpus to disk (116 files).
- **Malware/trojan/RAT/cryptojacker injector** — `MALWARE_SIMS` adds four **inert detection-test
  samples** (EICAR-style) to the RE/APK injector: trojan dropper, RAT stub, cryptojacker,
  generic malware loader. By construction they are lab-only (`.invalid`/`.test` hosts, bounded
  loops, no-op remote calls, no persistence) — built to test AV/EDR/YARA detections and train
  reverse engineers on authorised labs. Self-tests assert **both** detectability (RE markers)
  **and** inertness (no live indicators). `reverse.ts` gained three calibrated detector rows
  (cryptominer / RAT / trojan-dropper patterns).
- **Advanced security testing — cloud & infrastructure** (`cloudsec.ts`) — passive GET-only
  suite through the shared engine: SSRF→cloud-metadata, public S3/GCS/Azure/Firebase listings,
  unauthenticated Kubernetes API, unauthenticated Docker API, cloud credential file exposure.
- **AI offensive analyst** (`aianalyst.ts`) — deterministic finding→chain reasoning (10 chain
  rules: credential replay, data-store takeover, source disclosure, IDOR privesc, cloud
  credential theft, session hijack, trojanised build, schema takeover, token replay, phishing
  relay) with a **verdict-first, attacker-shaped output**: `VERDICT: PENETRABLE / CRITICAL /
  WEAK / SOLID`, the entry move, the payoff if it lands, and the attacker's next move —
  plus confidence, verification steps and remediation (the fix side), merged into the Smart
  analysis card.
- **Integration** — the web-exploitation, API-testing and SecretHunter modules are now wired
  into the scan pipeline (they existed but were not called); new CLI toggles
  `--no-webexploit / --no-apitest / --no-secrethunter / --no-cloudsec / --no-payloadlab`;
  the UI Smart analysis card shows **Attack chains** and **Smart next actions**.



- **Web exploitation engine** (`webexploit.ts`) — server-error SQLi probes, XSS sink reflection (incl. `javascript:` URI in hrefs), path traversal wordlist, SSRF redirect-detection, `.env`/`.git`/backup exposure paths. All in-scope, replayable, evidence-carrying.
- **API attack testing** (`apitest.ts`) — JS-derived endpoint discovery, GraphQL (GET + POST, introspection `__typename` litmus, batch-query stripping), IDOR/BOLA pairs (`/api/user/1`→`/2`, Bearer kept), POST-based auth tests (`/api/login` weak-password spray, `/api/register`), gRPC/grpc-web detection. Mutating checks run only on authorised Max or hacker-chain runs and are labelled passive otherwise.
- **SecretHunter** (`secretshunter.ts` + `jsanalyse.ts`) — cross-file credential correlation (host↔user↔pass triples), IDOR-pair generation, login-form detection with weak-autocomplete labels, replayable lab strikes; JS analysis decodes `atob`, extracts "Authorization: Bearer" and JWTs.
- **Reverse engineering lab + APK builder** (`apkbuilder.ts`, `reverse.ts`) — add any APK/ZIP/JS/HTML and inject **inert lab payloads** (beacon, credential-sink, SMS-sink, overlay, dynamic-loader, exfil-sim) into `assets/labscan_inject/` for RE testing; a pure-TypeScript ZIP reader/writer performs **web2apk / zip2apk / html2apk** builds with **auto healing** (folder unwrapping, index.html creation, non-web binary drop, cleartext-http fixes, oversize truncation) and **smart decision-making** (package id + app name derivation, each with a reason string). Builds emit a complete Gradle project (WebView `MainActivity.java` compile-verified against a generated stub SDK when `javac` exists), plus an optional real APK when `gradle` or `aapt`+`d8`+`apksigner` are on PATH. Every injection/build runs an immediate **RE self-test** (injected markers re-detected from the output) and every derived report attack passes through `analyzeBuffer` triage first.
- **Attack mode removed** — the scan is one auto pipeline (recon → vuln tests → late-stage strikes at Max). Imported report findings (`--import-report`, UI **Report import** card) still drive targeted strikes in authorised runs.
- **Smart analysis merged** — the plain-words summary now sits inside the Smart analysis card as its "In plain words" section (also renamed in text/markdown reports).
- **Expanded toolchain (v16.2)** — 13 more toggleable tools: technology fingerprint, certificate intelligence (SAN recon), TLS protocol matrix (1.0–1.3), header strength (CSP/HSTS/cookie quality), email security (SPF/DMARC/DKIM + authorised SMTP probe), DNS security (AXFR + open resolver), service exposure (Redis/Memcached/Mongo/ES/MySQL/Postgres/VNC/FTP/RDP/NTP), directory listing, well-known & robots (security.txt + robots/sitemap mining), open redirect, host header injection, mixed content, error verbosity. Interface settings: AMOLED black, compact density, reduce motion, header auto-collapse, default AutoHack mode, auto-download report. First-run terms-of-use gate.
- **Advanced attack suite** (`attacks.ts`) — JWT forge (alg=none + HS weak-secret cracking),
  subdomain takeover (12 CNAME services + unclaimed-body signatures), WAF/filter evasion
  (5 encoding variants × 5 parameter shapes), default basic-auth credential strikes
  (mutating, authorised runs only). Wired into the standard pipeline at effort ≥ 1.5.

## Deploy for real research use

**Local (Node ≥ 18, zero runtime dependencies):**
```bash
npm install && npm run build
npm run start:ui        # web UI on http://0.0.0.0:8790
npm test                # full module test suite
node dist/labscan.js https://target.lab --effort 2    # CLI scan
```

**Docker:**
```bash
docker build -t labscan .
docker run --rm -p 8790:8790 -v "$PWD/labscan.config.json:/app/labscan.config.json" labscan
```

**Phone (Termux)** — see the section below; the same `--ui` server serves the Material You
interface to the phone browser.

**HTTP API (all JSON):** `POST /scan` (run a scan with progress SSE), `POST /apkbuild`
(web2apk/zip2apk/inject with `kind: url|html|file`, `payloadIds`, `appName`, `packageId`),
`GET /payloads` (injectable lab/malware-sim corpus), `GET /download?build=&file=` (artifacts),
`GET|POST /config`, `GET /history`, `GET /health`.

**Configuration** — `labscan.config.json` next to the binary (created on first run, edited from
Settings): theme, seed colour, port timeout, default effort, WHOIS/TLS/RE/UDP toggles, proxy
mode + URL, LLM researcher endpoint pool, lab-login wordlists. Everything has safe defaults;
the file is git-ignored so keys never leave the device.

**Research ethics gates (by design, not optional):** scans run passive-only until effort > 2
asks a one-time authorised confirmation; mutating checks, brute force, lab logins and the
hacker chain only run on explicitly authorised runs (`--authorised`/`--hacker` or the UI
confirmation); malware-family samples are **inert detection-test corpora** (lab hosts only,
bounded, no persistence) for testing your AV/EDR/YARA pipelines — never weaponisable.

## Run it on your phone (Termux)

```bash
pkg install nodejs git
git clone https://github.com/sanhlaaung006-prog/labscan.git
cd labscan
node dist/labscan.js <target> --effort 2
```

(The compiled `dist/` is committed, so no build step is needed on the phone.
To rebuild from source anywhere: `npm install && npm run build`.)

## Usage

```
labscan <website|domain|IP> [options]
  --effort 1|2|3      1 quick · 2 standard · 3 deep (+ brute phases)   [default 2]
  --authorised        confirm permission (required for brute phases)
  --brute-login       also try default/lab credentials on the login form
  --creds <file>      user:pass per line for --brute-login
  --login-url <url>   login form URL (default <target>/login)
  --user-field <name> / --pass-field <name>
  --json <file>       also write a JSON report
  --md <file>         also write a Markdown report
  --timeout <ms>      per-connection timeout [900]
```

Examples:

```bash
node dist/labscan.js example.com --effort 1
node dist/labscan.js https://lab.local:8443 --effort 2 --json report.json
node dist/labscan.js ctf.local --effort 3 --authorised --brute-login --creds creds.txt
```

## Multi-target scope (real engagements have many targets)

The Scan input is a **scope box**, not a single-target field:

- Paste **one target per line** (or comma-separated): website URLs, domains, IPs, `host:port`,
  and **CIDR ranges** (`10.0.0.0/28` → host list, capped at 64/CIDR and 64 targets per run,
  /24 max block). `#` starts a comment line.
- Every target is scanned in sequence with `[i/n]` progress labels, its own cooldown check
  (skipped targets are noted, not fatal), its own report, and a combined run summary.
- The UI shows a combined card plus one expandable full report per target; downloads give the
  combined Markdown/JSON. The CLI takes comma-separated positionals or `--targets scope.txt`
  and writes per-target `out-1.json`, `out-2.json`, … files.
- Single-target runs behave exactly as before.

## Autonomous hacker mode (human-in-the-loop)

LabScope runs the whole kill chain itself — **recon → attack surface → exploitation →
credential strikes → penetration verdict** — while a human stays in the loop for exactly
two decisions: the **mode** and the **tools**.

- **UI (Scan view → Autonomous hacker card):** pick `Focused` / `Aggressive` / `Full`, toggle
  the tool chips (Recon, Web attacks, API attacks, Brute force, SecretHunter, Cloud, Advanced
  attacks, RE, LLM advisor), press **Run autonomous hack**. One Max-style confirmation, then
  the run is autonomous.
- **CLI:** `--autohack` (full) · `--autohack-aggressive` · `--autohack-focused` — requires
  `--authorised` (the human-in-the-loop gate). `--no-attacks` disables the advanced suite;
  every tool keeps its `--no-*` toggle.
- **Modes:** Focused (effort 2.2, passive-leaning) · Aggressive (2.6, active probes + AI attack
  planner + full hacker stage) · Full (3.0 = Max).
- Mutating/brute phases stay gated on an authorised run; the basic-auth strike is the loudest
  tool and never runs unauthorised. An autonomous run's report header carries the kill-chain
  line so it is self-describing.

## Effort levels

| Phase | L1 | L2 | L3 |
|---|---|---|---|
| DNS (A/AAAA/CNAME/MX/NS/TXT/PTR) | ✓ | ✓ | ✓ |
| WHOIS + IP geo | ✓ | ✓ | ✓ |
| Port scan (24 → ~90 ports, banners) | ✓ | ✓ | ✓ |
| HTTP status, server banner, plain-HTTP check | ✓ | ✓ | ✓ |
| Security headers (HSTS/CSP/XFO/XCTO/RP/PP) | ✓ | ✓ | ✓ |
| Cookie flags (Secure/HttpOnly/SameSite) | ✓ | ✓ | ✓ |
| TLS protocol/cipher/cert/SAN/expiry audit | ✓ | ✓ | ✓ |
| HTTP methods (OPTIONS/TRACE) | | ✓ | ✓ |
| Tech fingerprinting | | ✓ | ✓ |
| Exposure probes (`.git/HEAD`, `.env`) | | ✓ | ✓ |
| Subdomain brute force (143 words) | | | ✓ |
| Path brute force (195 paths, soft-404 aware) | | | ✓ |
| Login brute force (bounded + throttled) | | | ✓ with `--brute-login` |

## Ethics gates (by design)

- Brute-force phases run **only** at effort 3 **with `--authorised`**.
  Without it, the tool prints exactly what it skipped and why.
- Login brute force additionally requires `--brute-login`, is capped at
  120 attempts, throttled (250 ms), and stops at the first success.
- Every report header records the target, date, effort, and authorisation
  state. Only test systems you own or have permission to test.

## Output

Human-readable coloured report on stdout (progress on stderr), plus optional
JSON/Markdown files. Findings are tagged `[PASS] [WARN] [FAIL] [INFO]` with a
counted summary.

## Develop

```bash
npm install      # typescript + @types/node (dev only)
npm run build    # -> dist/
node dist/labscan.js <target>
```

## Web UI (clean interface)

```
node dist/labscan.js --ui          # → http://127.0.0.1:8790
node dist/labscan.js --ui=8080     # custom port
```

Open the address in a browser: paste a URL/domain/IP into the input bar,
pick the effort beside it — **Lite** (fast recon, results in plain words),
**Medium** (deeper recon + full port scan), **Max** (recon + vulnerability
tests + brute force; tick the authorised box first). Watch the scan step/
step, then copy the report or download it as `.md` / `.json`.

Effort names: `1`/`lite` = Lite · `2`/`medium` = Medium · `3`/`max` = Max
(e.g. `--effort max`). Every report starts with an "In plain words" summary
so Lite output is readable without security jargon.

## Android 15 / Material You UI + Settings

The web UI now follows Android 15's Material You (Material Design 3) design,
built from Google's open-source Material Design 3 tokens/components
(`google/material-web`, `material-color-utilities`, Apache-2.0) with
Material Symbols icons (Apache-2.0, embedded as inline SVG — fully offline):

- **Dynamic colour** — pick a seed colour in Settings (or a custom one) and
  the whole UI palette is generated from it, light or dark, like Android 15.
- **Pill search field**, **segmented buttons** (Lite/Medium/Max, theme,
  result view), **M3 switches**, a **slider**, assist **chips**, a collapsing
  large top app bar, ripple effects, and a **bottom navigation bar**
  (Scan / Settings).
- Progress streams as a checklist with a linear indicator; the authorised
  confirm and lab-login test are switches, with advanced login fields
  (login URL, form field names, credentials) under an expander.

### Settings / config file

Settings save to **`labscan.config.json`** in the working directory
(override with `$LABSCAN_CONFIG`) and the CLI reads the same file:

| Key | Meaning |
|---|---|
| `theme` | `system` / `light` / `dark` |
| `seed` | dynamic-colour seed `#RRGGBB` |
| `defaultEffort` | 1 Lite · 2 Medium · 3 Max |
| `timeoutMs` | per-connection probe timeout (200–5000) |
| `subdomains` | Max: subdomain brute force on/off |
| `paths` | Max: path discovery on/off |
| `bruteLoginDefault` | Max: pre-tick lab-login test |
| `rememberTarget` | UI restores the last target |
| `resultView` | `both` / `summary` / `raw` |

Edit the file by hand, use the Settings page, or Export/Import JSON.
CLI equivalents: `--no-subdomains`, `--no-paths` (explicit flags win over
the config file).

## Design lock

The Android 15 / Material You UI design is **locked** (2026-12-20): layout,
CSS, colours and components must not be altered without explicit approval.
New features reuse the existing components exactly as they are — functional
changes only.

## Payloads & multi-step tools

Payload lists (deduplicated, in `src/wordlists.ts`):

- **247 subdomains**, **304 paths**, **73 lab/default credential pairs**,
  **17 common login-form locations**.
- Sensitive-content hints (keys, tokens, backups, terraform/kube state,
  .git/.env variants, framework debug endpoints…) used to classify hits.

Multi-step chains (each step feeds the next, effort-gated as before):

1. **Content-verified exposure probes** (effort ≥ 2) — `.git/HEAD`, `.env`,
   `wp-config.php.bak`, `backup.sql`, `id_rsa`, `docker-compose.yml` are
   only flagged when the *content* matches, not on a bare 200.
2. **Smart follow-up probes** (effort ≥ 2) — fingerprint → targeted chains,
   e.g. WordPress → wp-json → username-enumeration check; plus always-on
   content-verified checks for security.txt, OpenAPI/Swagger docs, Spring
   Actuator health and GraphQL.
3. **Subdomain follow-up** (Max) — every discovered subdomain (up to 20)
   is probed over HTTP/HTTPS; status, page title and server are reported.
4. **Path verification** (Max) — interesting path hits are re-fetched and
   their content checked for sensitive material before classification.
5. **Login-form discovery** (Max, lab logins) — the login form is located
   automatically (configured URL first, then the 17 common locations) and
   its real field names + POST target are learned from the HTML.

## Lab logins live in Settings/config

Lab-login testing exists because "default password still on a lab system"
is a real finding only a credential check can prove — but it is configured
in **Settings**, not on the Scan screen. Enabled at Max only, with the
authorised switch on, bounded (≤250 tries) and throttled.

Config keys: `labLoginEnabled`, `labLoginCreds` (user:pass lines; blank =
built-in 73-pair list), `labLoginUrl` (blank = auto-discover),
`labLoginUserField`, `labLoginPassField`. The old `bruteLoginDefault` key
is still accepted as an alias for `labLoginEnabled`. CLI: `--brute-login`
forces on, `--no-brute-login` forces off, `--creds` overrides the config
credentials.

## Effort bar, Tools toggles & one-time Max confirmation

- The authorised switch was removed from the Scan screen. The first Max
  scan pops a one-time **“Authorised target check”** dialog; once confirmed
  on a device it does not pop again (`maxConfirmed` in the config — reset
  it via Settings → Reset defaults). The scanner itself still refuses
  brute-force phases unless that confirmation has been given.
- **Effort bar** on the main screen: a slider (Lite ↔ Medium ↔ Max) with a
  value chip, tick labels and a plain-language description.
- **Tools card** on the main interface: toggle WHOIS+IP info, TLS audit,
  deep HTTP fingerprint, exposure probes, smart follow-up probes,
  subdomain brute force, path discovery and the lab login test. Toggles
  sync with Settings and save to config keys `whoisGeo`, `tlsAudit`,
  `deepHttp`, `exposureProbes`, `smartProbes` (plus the existing
  `subdomains`, `paths`, `labLoginEnabled`). CLI equivalents:
  `--no-whois`, `--no-tls`, `--no-deep`, `--no-exposure`, `--no-smart-probes`.
- **Smart AI analysis** in results: an automatic risk score (0–100 + grade)
  and a “Fix first” priority list derived from finding severities, computed
  on-device (no external AI service). The same priority/risk lines are
  included server-side in the plain-words summary and exported reports.

## Smooth effort bar, tool guides, Smart operator & active probes

- **Effort bar** is now a continuous slider with a blurred accent glow:
  the colour morphs smoothly Lite (teal) → Medium (dynamic primary) →
  Max (red), the thumb snaps with an eased animation on release, tick
  labels are tappable, and the description blurs/crossfades on switch.
- **Tools card** shows only icon + name + switch per tool. The ⓘ button
  on each row opens a guide dialog explaining what that tool does.
- **Smart operator** (`src/operator.ts`): after initial recon it reads the
  live findings and decides the next moves like a senior operator —
  WordPress detected forces the WP follow-up chain even at Lite; exposed
  database/cleartext ports are escalated and prioritised; weak TLS is
  flagged "fix first"; at Medium+ it maps the login surface (recon only)
  and the Max lab-login phase reuses that exact form. Every decision is
  logged in the "Smart operator" report section.
- **Active attack probes** (opt-in toggle, default off; Max + authorised
  only): FTP anonymous-login check, unauthenticated Redis (`PING`) and
  Elasticsearch checks, SQL-error / reflection / open-redirect web probes,
  plus dangling-CNAME subdomain-takeover detection at any effort.
  CLI: `--active-probes` / `--no-active-probes`.

## Continuous effort bar, more offensive payloads & packet-level device tools

The effort bar is now **unfixed**: a smooth 1.00–3.00 continuum (no snapping
to Lite/Medium/Max — ticks are just tap landmarks). The chip shows the
nearest label + intensity % (e.g. `Medium · 79%`) and the accent colour
morphs continuously teal → dynamic primary → red. Intensity scales the work:

| Effort | Behaviour |
|---|---|
| 1.0 | top ports, header/cookie/TLS audit, light recon |
| 1.4+ | content-verified exposure probes phase in |
| 1.5+ | deep HTTP fingerprint + UDP packet scan + login-surface mapping |
| 1.6+ | smart follow-up probes (operator can force earlier for WordPress) |
| 1→2 | extra ports scale in smoothly (24 → 1,000 ports) |
| >2.0 | brute phases start — wordlist fraction and login attempts scale with effort (partial at 2.4 ≈ 106/264 subdomains, 144/359 paths; full at 3.0). The one-time authorised dialog triggers here. |

Payloads grew to **264 subdomains, 359 paths, 106 credential pairs**
(incl. pfSense/OPNsense, Grafana, Portainer, Jenkins, GitLab, Sonar,
Zabbix, Kali, Docker…). Active probes gained path-traversal (`/etc/passwd`),
SSTI arithmetic, and CRLF/header-injection payloads.

**Device / packet-level tools** (`src/device.ts`, `src/packets.ts`): every
scan starts with a capability check (Android/Termux, root signals via
su/Magisk paths, uid, external tools like nmap/tcpdump/tshark/hping3).
- *Privileged/rooted:* packet-level mode — connected-UDP packet scan
  (DNS/NTP/SNMP/SSDP/IKE/mDNS…, open vs filtered from replies + ICMP),
  hand-built SNMPv1 probe, and (Max + active probes) an external nmap SYN
  scan, via `su -c` on rooted Android when needed.
- *Non-root:* automatically falls back to non-root techniques (TCP connect
  scan, connected-UDP, banners) and says so in the report's Device section.
New active scripts: SMTP open-relay, unauthenticated Memcached stats and
Docker API, SNMP `public` community, and a hand-built DNS AXFR
zone-transfer probe. Toggle: **UDP packet scan** (`udpScan`, `--no-udp`).

## v7 — Automatic VPN/proxy at run start, automated reverse engineering, live-to-live speed

### Automatic anonymity: VPN/proxy comes up when the run starts

`src/proxy.ts` + the tunnel layer in `src/net.ts`. Set it in
**Settings → Anonymity**, in `labscan.config.json` (`proxyMode`, `proxyUrl`),
or on the CLI (`--proxy-mode off|custom|tor-auto`, `--proxy-url <url>`,
`--tor`). At scan start (phase 0a, before any target traffic) LabScope brings
the proxy up automatically:

- **tor-auto** — reuses a Tor SOCKS proxy already listening on
  `127.0.0.1:9150`, or starts the installed `tor` binary itself (found via
  the device-capability PATH search: Termux `pkg install tor`, or
  desktop apt/brew) and waits for it to bootstrap.
- **custom** — your own `socks5://host:port` (optional user:pass auth) or
  `http://host:port` HTTP CONNECT proxy (e.g. a VPN app's local proxy).

All HTTP fetches (recon, fingerprint, exposure/smart/active probes, path &
login brute force), TCP/TLS port probes, TLS audits and WHOIS tunnel through
it (`connectViaProxy` SOCKS5/HTTP-CONNECT handshakes underpin `proxyFetch`
and every probe). One honest limit remains: the raw UDP packet
probes stay on the device's direct path — for total cover run an OS-level
VPN alongside. (DNS itself resolves through the proxy via encrypted
DNS-over-HTTPS — see v7.1 below.) And if the proxy cannot start, the report says so
loudly — `Proxy failed — running direct` — instead of silently scanning
uncovered. When active, the effective proxy (credentials masked) is logged.

### Automated reverse engineering — decisive when it counts

`src/reverse.ts` is a static triage engine; nothing is ever executed.
During a Max scan (toggle **Reverse engineering**, default on), when path
discovery verifies a downloadable artifact (`.apk/.dex/.jar/.ipa` — 8
artifact paths added to the wordlist, now **367 paths**), LabScope downloads
it through the proxy (≤12 MB) and decides on the spot:

- format (APK/JAR/ZIP, DEX, ELF + arch, PE, Mach-O, Java class, script),
  SHA-256, entropy, archive entries (≤30 MB decompressed);
- APK manifest permissions parsed from the binary AXML string pool;
- extracted strings mined for embedded URLs/IPs/emails, hardcoded-secret
  patterns (AWS/GitHub/Google/Slack keys, embedded private-key blocks,
  credential assignments) and risky capability strings (process execution,
  dynamic DEX loading, SMS/telephony/device-id APIs, accessibility abuse,
  package-install APIs, su/Magisk paths, crypto, WebView bridges,
  root/emulator checks).

**Decisive verdict:** secret indicators, high-risk capabilities, or
sensitive permissions (SEND_SMS, REQUEST_INSTALL_PACKAGES,
SYSTEM_ALERT_WINDOW, RECORD_AUDIO, …) → FAIL *"High-interest sample —
manual reverse engineering recommended"* with the reasons listed. Unknown
format → treat as untrusted. Otherwise a routine INFO. Standalone use on
any artifact (phone or PC): `labscan --analyze <file>` prints the triage
and exits 1 = high-interest, 0 = routine (`--json` dumps the full analysis).

### Live-to-live at speed — how fast break-ins actually work, mirrored here

Professionals don't brute-force everything; they win on speed by hitting
the weakest visible door first. LabScope's pipeline follows the same order,
identically on mobile (Termux/Android) and PC (one Node codebase):

1. **Parallel first touch** — DNS, WHOIS, top-port probe and HTTP
   fingerprint run concurrently; a broad shallow picture in seconds (Lite).
2. **Highest-value surface first** — the Smart operator turns findings into
   a queue: exposed files/services (`.env`, `.git`, open DBs, unauthenticated
   Docker/Redis/Elasticsearch), default/unchanged credentials on admin
   panels and login forms, and framework quick-wins (WordPress
   REST/XML-RPC user enumeration, Laravel/.env leakage, Spring Actuator,
   GraphQL introspection, OpenAPI docs).
3. **Cheap before expensive** — small high-signal wordlists and
   content-verified probes first (`PATHS_SMALL`, soft-404 suppression so
   only real hits count); full 367-path / 264-subdomain sweeps only at Max,
   with the effort bar scaling wordlist depth smoothly from 2.0.
4. **Verify, don't guess** — exposure flags require proof content; the
   lab-login phase reuses the exact login form the operator mapped.
5. **Samples get triaged immediately** — artifact hits go straight to the
   RE verdict above instead of queueing manual work.

Same config file, same flags, same report on phone and desktop; device
capabilities (root, tor/ssh/nmap in PATH) only add extras, never gate the
core techniques.

### v7.1 refinements

- **DNS through the proxy (DoH).** With anonymity on, DNS no longer leaks
  to the local resolver: target resolution (A/AAAA/CNAME/MX/NS/TXT/PTR),
  `lookupAll`, subdomain brute force and AXFR NS lookups all resolve via
  DNS-over-HTTPS *through the tunnel* (`dohResolve` in `net.ts`; default
  endpoint `https://dns.google/resolve`, override with `LABSCAN_DOH_URL`
  for a self-hosted resolver). DoH transport failures fall back to the
  system resolver; the raw UDP packet probes remain the one direct path.
- **`--analyze-url <url>`.** Reverse-engineering triage of a remote sample
  without downloading it by hand; honours `--proxy-mode`/`--proxy-url`/
  `--tor` (and says so on stderr if the proxy fails). Same decisive
  verdict and exit codes as `--analyze` (1 = high-interest, 0 = routine).
- **Timing.** Every report now ends with a Timing section — total scan
  seconds at the chosen effort — so the speed-vs-depth tradeoff of the
  effort bar is visible live-to-live.

### v7.2 UI refinements

- **Tools card is now a compact 4-column tile grid** (4×3 for the 11 tools)
  — icon, label and switch per tile, ⓘ guide tucked in the corner —
  roughly half the height of the old tall list.
- **Settings sections start unopened.** All seven cards are collapsed by
  default; tap any header to expand it (chevron rotates, ~0.2s) and tap
  again to close. Every toggle/field inside works exactly as before and
  still persists to the config file.
- **Minimal, fast motion:** 120–200ms transitions on tiles, switches,
  chevrons and card expansion only; `prefers-reduced-motion` disables them.

## v8 — Auto / Attack slide mode, report import, appbar overlap fix

A **Mode slide switch** (Auto | Attack, sliding thumb, ~0.18s) sits at the
top of the Scan screen and is remembered in config (`scanMode`).

- **Auto** (default) — the classic pipeline: recon first, vulnerability
  tests next, offensive stages in the late stage, steered by the Smart
  operator and the effort bar.
- **Attack** — goes straight to advanced methods. Two ways to aim it:
  1. **Import an existing vulnerability report** (Attack panel → *Import
     report file*): LabScope JSON/Markdown reports and generic
     severity-tagged text are parsed (`src/importer.ts`); the target is
     filled in automatically and the findings become an **Attack plan** —
     priority ports from the report are probed first, strike steps are
     derived from the findings (Redis/ES/Docker/FTP/SMTP/SNMP/AXFR checks,
     WP chain, SQL/web probes, login attacks…), and artifact URLs found in
     the report go straight to RE triage.
  2. **Or attack as-is**: brute phases and active probes run at any effort
     (wordlist intensity floor 60% in attack mode), still authorised-gated
     behind the same one-time confirmation as Max.
  CLI parity: `--mode attack --import-report <file>` (target optional when
  the report carries one).

**Appbar overlap fixed.** The sticky "Scan a target" bar was 88%
translucent with blur, so scrolled content bled through the title while it
animated 34→21px and the subtitle snapped shut. The bar is now solid, gains
a hairline border + shadow when compact, and title/subtitle animations are
synced at 0.18s (subtitle collapses via max-height) — no more see-through
overlap while scrolling.

## v9 — Header de-glitch, Attack-mode effort (no recon), more Settings

**Header glitch fixed for good.** The \"Scan a target\" / Settings title no
longer morphs size while scrolling (fixed 26px in both states), and the
compact toggle uses hysteresis (compacts past 140px, releases below 40px,
rAF-throttled) — no threshold flicker at any scale, on both screens.

**Attack-mode effort now means attack intensity, not recon coverage.**
Attack mode skips recon entirely: no DNS record sweep, no WHOIS/geo, no
TLS audit, no exposure/operator recon probes (a \"Recon skipped\" line is
logged in the Attack plan). The effort bar instead scales only offensive
weight — port coverage, UDP packet probes (from 1.3), active service/web
payloads, RE depth, and the brute wordlists (subdomain + path payloads
ramp in at 1.5+, full lists at 3.0). The effort description text switches
per mode in the UI (\"Direct strike\" → \"Mid intensity\" → \"Max intensity —
full payloads … No recon phases\").

**More Settings (all persisted, all wired in):**

- **Default mode (Auto/Attack)** in Scan defaults — two-way synced with
  the top slide switch; either one updates the other and `scanMode`.
- **Max login attempts** slider (10–250) in Lab logins — caps the
  lab-login credential run; the effort bar still scales below the cap
  (`labLoginMaxAttempts`, CLI `--lab-login-max`).
- **DNS-over-HTTPS endpoint** in Anonymity — overrides the proxy-mode DNS
  endpoint (`dohUrl`, CLI `--doh-url`; env `LABSCAN_DOH_URL` still wins).
- **Test proxy** button in Anonymity — actually dials out through the
  custom proxy (SOCKS5/HTTP CONNECT → example.com:80) or checks Tor on
  9150, and reports the result inline (`POST /proxy-test`); the live
  proxy setting is restored afterwards.

## v10 — AI multi-planned attacking (last stage) + severity guide

**AI at the last stage.** After recon, vulnerability tests, brute force
and RE have collected every finding, the AI (`src/aiattack.ts`) reads all
FAIL/WARN results — e.g. "6 fail, 12 warn" — builds **one prioritised
multi-step strike plan**, and executes it with the existing tools:

1. **Service strikes** — Redis/Elasticsearch unauthenticated, FTP
   anonymous, SMTP open-relay, Memcached, Docker API, SNMP, AXFR.
2. **Disclosure strike** — fetches sensitive paths (`.env`, `.git/config`,
   SQL dumps, actuator, …) and classifies the content; leaked credentials
   are extracted.
3. **Web payload strike** — active SQLi/XSS/LFI/SSRF probes (also chained
   onto discovered subdomains).
4. **Credential strike** — login brute force, *chained*: secrets extracted
   by step 2 are tried first.
5. **TLS verification / dangling-DNS takeover check.**
6. **RE evidence notes** — static secret/capability findings are flagged
   for manual lab validation (the AI never fires artifact credentials).

Confirmed strikes are written back as **FAIL** findings with the source
finding cited; resisted strikes stay INFO evidence. In Attack mode the
imported report's findings feed the same planner. Gated like the other
offensive stages: Max effort in Auto (any effort in Attack), authorised
confirmation required, step cap scales with effort (4→16). New Tools-card
tile **"AI multi planned attacking"** (`aiAttack`, default on; CLI
`--no-ai-attack`).

**Severity guide.** Results now carry a permanent legend under the count
chips — **FAIL** (red) critical & exploitable, fix first · **WARN**
(amber) must change your security settings (attackers chain warnings) ·
**PASS** (green) safe · **INFO** observation — with a **Severity guide**
button opening the full explanation (also in the CLI text report and the
Markdown export footer).

## v11 — Smart AI analysis narrates findings; LLM researcher coordination (keyless)

**Smart AI analysis now explains itself.** The results card grew from a
score + "fix first" list into four sections built from the actual
findings:

- **What we found** — the top FAILs (then WARNs) in plain words.
- **How hackers can exploit it** — a concrete attacker playbook per
  finding (unauthenticated Redis dump, Docker-API-to-root, leaked-secret
  replay, clickjacking chains, CVE matching, credential replay…),
  generated from the finding text.
- **What LabScope tried** — stage-by-stage narration derived from the
  sections present (DNS/WHOIS recon, port/UDP probes, HTTP/TLS audit,
  brute force, active probes, RE triage, AI strikes with confirmed/resisted
  counts, proxy cover…).
- **What LabScope can do next** — contextual next steps: re-strike
  confirmed paths in Attack mode via report import, fix order, artifact
  quarantine, covered re-runs, enabling the researcher.

**LLM researcher coordination.** New Tools tile **"LLM researcher"**
(off by default, opt-in) plus a Settings → *AI researcher (LLM)* card.
After the AI strike stage, LabScope sends a **redacted** summary of its
findings (plus the AI strike outcomes, so the researcher reasons over
real tool output) to a **keyless** public LLM endpoint and folds the
reply into the report (`LLM researcher` findings, a coordination block
in Smart AI analysis, and a CLI stdout section). Verified keyless lanes
(Dec 2026): Pollinations Classic — `GET text.pollinations.ai/{prompt}`
(plain text) and its OpenAI-compatible POST lane (model `openai-fast` /
`gpt-oss-20b`); free tier ≈1 request/45s per network, ≤100/day, prompt
≤16k chars. Settings includes **Find keyless endpoints**, which probes
the candidates from this device (through the proxy when on) and fills in
the first that answers; the endpoint is editable (`--llm`,
`--llm-url <tpl>`). Credential values and cloud keys are redacted before
sending; any failure (down/rate-limited) warns once and the built-in
analysis is used unchanged.

## v12 — LLM endpoint pool: multiple keys/endpoints, automatic rotation + silent failover

The single researcher endpoint became a **pool** (Settings → *AI
researcher (LLM)*, up to 12 entries). Each entry has a label, endpoint
URL, optional API key and optional model, plus an enable toggle:

- **Presets** (tap to prefill the form): Pollinations Classic GET and
  the Pollinations OpenAI lane (both keyless), OpenRouter
  (`openrouter/free`), Gemini AI Studio (`gemini-3.8-flash`, free key),
  Groq (`openai/gpt-oss-120b`, free key) and OpenAI. Any OpenAI-style
  `.../chat/completions` URL works; models default per-host when blank.
- **Automatic rotation:** every researcher call starts at a rotating
  position in the pool (`llmNextIndex`, persisted after each success),
  which spreads load across free lanes — each with its own quota.
- **Silent failover:** if an endpoint is down, slow or rate-limited,
  LabScope quietly tries the next one (up to 4 attempts / 60s). A
  warning with every attempt's error appears only when *all* fail.
- **Find keyless endpoints** now probes the pool *and* the keyless
  presets (through the proxy when on) and auto-adds live keyless lanes.
- Keys stay in this device's `labscan.config.json` only, and are shown
  masked (••••last4) in the pool list. Legacy single `llmEndpoint`
  configs migrate into the pool automatically; an empty pool falls back
  to the built-in Pollinations Classic entry.

## v13 — LLM modes: lead the chain, coordinate with the AI, vuln-scan, or auto-all

Settings → *AI researcher (LLM)* gains an **LLM mode** segmented control
(config `llmMode`, CLI `--llm-mode auto|lead|coordinate|scan`;
`--llm-mode` also enables the researcher). The Tools tile shows the
active mode under *LLM researcher*.

- **Auto all** (default) — LabScope resolves per run: with exploitable
  FAILs or in Attack mode the LLM **leads** the chain; otherwise it
  **coordinates** with the built-in AI (plus a missed-vulns section).
- **Lead attack chain** — the LLM is planner-in-chief: it returns a
  numbered `CHAIN-PLAN` block, and LabScope executes the matched steps
  with its own verified strike primitives (disclosure → credential
  chaining included) under a new *LLM attack chain* report section.
  Execution requires an authorised run (Max in Auto · Attack mode);
  otherwise the plan is kept as notes. Steps LabScope cannot map to a
  verified primitive become manual notes — the LLM never runs free-form
  commands. With the built-in AI attack disabled, lead mode still strikes.
- **Coordinate with AI** — the pre-v13 behaviour, collaborating with
  LabScope's AI strike outcome: exploit narrative, coverage judgement,
  follow-up strikes (text only, nothing extra executes).
- **Vuln scan only** — independent vulnerability review: missed
  vulnerabilities, false-positive suspects, severity corrections, top
  risks. No attack planning.

The effective mode is printed in the researcher findings, the Smart AI
card header ("LLM researcher coordination — Lead attack chain", …), and
the CLI `== LLM researcher (…)` section. All modes keep v12's rotating
pool, silent failover and secret redaction.

## v14 — Scan memory (cooldown + cracked targets) and Full Hacker Mode

Every completed scan is now saved to **scan memory**
(`labscan.history.json` next to the config; env `LABSCAN_HISTORY`
overrides). The entry stores the target, mode, effort, duration, result
counts, top FAIL titles and whether credentials were **cracked** —
never passwords. Two things follow:

- **Same-target cooldown** (default **60 s**, `scanCooldownSec` 0–3600
  in Settings → *Scan memory*, CLI follows config): re-running a target
  that just finished is blocked — the CLI exits with the last run's
  summary, the UI shows *Blocked by scan memory* with when it ran. This
  saves time, energy and resources; `scanCooldownSec: 0` disables it.
- **Cracked targets are remembered** — Settings → *Scan memory* lists
  recent runs with the cracked marker, so later sessions know which
  surface already fell. A *Clear scan memory* button wipes the file.

### Full Hacker Mode

A Tools tile + Settings card (`hackerMode`, CLI `--hacker` /
`--no-hacker`) for labs and CTFs you own: the all-out last stage,
**time-boxed under a minute** (default ~50 s budget, every phase checks
the clock). It takes *everything the scan found* — cracked logins,
credentials harvested from exposed files, captured tokens, open ports,
subdomains — and **replays it everywhere**:

1. **Vault expansion** — re-sweeps sensitive paths (plus extras like
   `wp-config.php`, `id_rsa`, `dump.sql`) harvesting credential pairs
   and tokens into the vault.
2. **Credential reuse** — the vault + lab defaults are replayed on the
   main web login, subdomain logins, FTP/Redis/SMTP AUTH (new service
   checks), and HTTP Basic/Bearer tokens against auth walls.
3. **Service sweep** — unauthenticated Redis/Elasticsearch/FTP
   anonymous/SMTP relay/Memcached/Docker API/SNMP/zone-transfer strikes
   on every open port, in parallel.
4. **Web payload sweep** — the full SQLi/XSS/LFI/SSRF/redirect set.

Successful replays are **FAIL** findings ("Credential reuse cracked web
login — credentials accepted … this pair now replays on every remaining
surface"), the target is marked **cracked** in scan memory, and the
Smart AI card shows what cracked first. Runs on **authorised scans
only** (the confirmation switch; CLI `--authorised`) — like every other
offensive stage, it only replays what the report already tests, just
aggressively, with found secrets.
