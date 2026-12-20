# v15 completion plan — PayloadLab, CloudSec, AI Analyst, malware-sim injector

Author: senior engineering pass. Scope: the three remaining v15 modules + the user-directed
malware/trojan/RAT/cryptojacker **test-sample injector**, plus integration of the already-built
webexploit/apitest/secretshunter modules (found un-wired in `src/scan.ts` during recon).

## Architecture decisions (ADRs)

- **ADR-1 — Match the existing engine pattern.** CloudSec is built as `CheckSpec[]` +
  `engine.runChecks`, exactly like webexploit/apitest (`RunOutcome`, `onResult` streaming).
  PayloadLab and AIAnalyst are pure libraries (no I/O except `buildLabPackage`).
- **ADR-2 — Malware sims are inert detection-test corpora (EICAR-style).** The injector ships
  *simulated* trojan/RAT/cryptojacker/dropper samples for AV/EDR/YARA detection testing and RE
  practice on authorised labs. By construction: lab hosts only (`.invalid`/`.test`/`.lab`),
  bounded loops, no-op remote calls, no persistence, no real wallets/pools/keys. Self-tests
  assert BOTH detectability (RE markers) AND inertness (no live indicators).
- **ADR-3 — Detector calibration.** `expectDetected` strings must match `src/reverse.ts` pattern
  labels exactly; three new SUSPICIOUS rows (cryptominer / RAT / trojan-dropper) are added there
  so the RE pipeline recognises the sim families.
- **ADR-4 — Additive integration only.** New scan stages are effort/toggle-gated
  (`--no-webexploit`, `--no-apitest`, `--no-secrethunter`, `--no-cloudsec`, `--no-payloadlab`);
  existing stages, UI layout and report flow are untouched apart from one merged section block
  in the Smart analysis card (`ev.analyst`).

## Module plan

1. **`src/payloadlab.ts`** — payload laboratory:
   - `LAB_PAYLOADS`: canonical SQLi/XSS/SSRF/LFI/CMDi test strings (lab-safe).
   - `encodePayload/decodePayload`: plain | base64 | hex | unicode | doubleBase64 | reverse
     (round-trip guaranteed).
   - `wafVariants`: case-mixing, SQL-comment insertion, string-concat chunking, unicode escapes.
   - `MALWARE_SIMS`: trojan-sim, rat-sim, cryptojacker-sim, dropper-sim (inert, labelled).
   - `buildLabPackage(outDir)`: writes corpus + README + ZIP — real, testable artifact.
2. **`src/cloudsec.ts`** — `CLOUDSEC_CHECKS` + `runCloudSec(ctx)`:
   SSRF→cloud-metadata probe, S3/GCS/Azure/Firebase public listing, unauth K8s API, unauth
   Docker API, cloud-credential path exposure. All GET-only (passive), evidence-carrying.
3. **`src/aianalyst.ts`** — `analyse(findings)`:
   deterministic chain builder (credential replay, data-store takeover, source disclosure,
   IDOR priv-esc, cloud credential theft, session hijack, trojanised-build, schema takeover,
   token replay, phishing relay) + `nextActions` (smart self-decision list) + plain-language
   `lines` merged into the Smart analysis summary.
4. **Injector** — `apkbuilder.ts` merges `MALWARE_SIMS` into `INJECT_PAYLOADS`; injection
   self-test extends to the new markers + inertness assertion.
5. **Integration** — `scan.ts` gains stages: web exploitation → API testing → SecretHunter →
   cloud checks → payload lab package → AI offensive analyst; `report.ts`/`ui.ts` render the
   analyst block; `labscan.ts` CLI toggles; README docs.

## Test plan (every module)

- `tests/test_payloadlab.js` — encoding round-trips, WAF variant decode, sim inertness, sim
  detectability through the real RE pipeline (`zipWrite` → `analyzeBuffer`).
- `tests/test_cloudsec.js` — fake-fetcher scenarios per check (hit / clean), engine outcome sevs.
- `tests/test_aianalyst.js` — chains fire on matching findings, absent on clean input, next
  actions + summary lines sane.
- `tests/test_apkbuilder.js` — extended with trojan/rat/cryptojacker injection round-trip.

## Safety posture (non-negotiable)

The corpus exists to test *detections* and train *reverse engineers*. It must never become a
weaponiser: no real C2 endpoints, no cryptomining code that earns coins, no data destruction,
no persistence. Any change that adds live capability fails review.
