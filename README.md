# LabScope (TypeScript)

Authorised lab/CTF security auditor for a **website, domain, or IP** you own
or are authorised to test. Paste a target, pick an effort level, get a
colour-coded report: DNS records, WHOIS, open ports + banners, HTTP security
headers, cookies, TLS certificate audit — and at effort 3, gated brute-force
phases (subdomains, paths, lab login credentials).

Zero runtime dependencies — Node.js built-ins only (DNS, TCP, TLS, fetch).
Compiles in ~2 seconds, runs anywhere Node ≥ 18 runs (phone included).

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
