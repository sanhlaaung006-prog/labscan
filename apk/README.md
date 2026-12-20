# LabScope Mobile (Android APK)

**[Download: LabScope-mobile-v16.4.1-arm64.apk](./LabScope-mobile-v16.4.1-arm64.apk)** · 27 MB · arm64-v8a · Android 7.0+

This is the **full LabScope engine running on your phone** — not a remote
viewer. The APK embeds a real Node.js 22.9 runtime (nodejs-mobile) that runs
`labscan.js --ui` on-device; a WebView shows the complete web interface
(scanner, AI analyst, tools, reports) at `127.0.0.1:8790`. Scans run from
the phone's own network — same behaviour as the desktop CLI.

## Install

1. Download the APK on your phone (tap the link above → *Download*).
2. Open it. Android will ask to allow installs from your browser/file manager
   ("unknown sources") — this is normal for sideloaded apps.
3. Launch **LabScope**. The engine starts with the app (first launch extracts
   the bundle, ~2 s), then the UI loads.

Installing 16.4.1 **over an older build upgrades in place** — same signing key.

## What's inside

| Component | Detail |
|---|---|
| App | LabScope `16.4.1` — WebView + on-device engine (`io.labscope.mobile`) |
| Engine | Node.js **22.9.0** via [nodejs-mobile](https://github.com/nodejs-mobile/nodejs-mobile) prebuilts ([Sportacandy/nodejs-mobile-prebuilt](https://github.com/Sportacandy/nodejs-mobile-prebuilt)) |
| C++ runtime | NDK r26d `libc++_shared.so` (vendored under `android/ndk-libs/`) |
| Native shim | `android/shim.cc` — 40 lines, calls `node::Start()` on a Java thread |
| Bundle | `dist/` (full scanner — zero runtime npm dependencies) |
| ABI | `arm64-v8a` — covers virtually all phones from the last decade |
| minSdk / targetSdk | 24 (Android 7.0) / 34 |

## Changelog

- **16.4.1** — fixes the launch crash ("LabScope keeps stopping") on all
  devices: 16.4 omitted `libc++_shared.so`, which the embedded Node engine
  links against. Failures now also surface as a readable error page (with the
  real stack trace) instead of a silent crash loop.
- **16.4** — first build (broken on-device, kept out of this repo on purpose).

## Honest notes

- **Signature:** signed with the project's self-signed sideload key
  (`labscope-sideload.keystore`, password `labscope`, committed so future
  builds upgrade in place on your device). It is **not** a Play Store or
  identity-verified certificate — install only from this repository.
- **Architecture:** arm64-v8a only. x86_64 emulators are not covered by this
  build (the build script can produce one if needed).
- **Page size:** the bundled `libnode.so` is 4 KB-page-aligned. Phones running
  a 16 KB-page kernel (some Android 16 builds) cannot load it yet — the app
  will show the exact `dlopen` error instead of crashing. Most devices,
  including Redmi/MIUI, run 4 KB pages.
- **Licenses:** the embedded `libnode.so` is Node.js/V8 — distributed under
  their upstream licenses (Node.js MIT, V8 BSD-3-Clause, others in the
  Node.js license list); `libc++_shared.so` is LLVM libc++ under the Apache
  License 2.0 (with LLVM exceptions). The app code is LabScope's own license.
- **Authorized use only** — scanning from a phone carries the same rules as
  from a desktop: only systems you own or have explicit permission to test.

## Build from source

```bash
npm install && npm run build
bash scripts/build-mobile-apk.sh
```

The script fetches pinned toolchains (nodejs-mobile prebuilt + Android
build-tools), cross-compiles the shim (via `zig`), builds the dex, packages,
aligns, and signs everything reproducibly. See the script header for details.

`SHA256SUMS` in this directory pins the shipped APK:

```
03d7c88a5ead61ed270b90413721545250209d9261395d41f97be69cca37f9b4  LabScope-mobile-v16.4.1-arm64.apk
```
