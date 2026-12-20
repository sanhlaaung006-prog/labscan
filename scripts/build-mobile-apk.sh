#!/usr/bin/env bash
# build-mobile-apk.sh — build LabScope Mobile (Android APK) from source.
#
# Produces: apk/LabScope-mobile-<version>-arm64.apk
#   A real, signed, installable APK that runs the FULL LabScope engine
#   on-device: an embedded Node.js 22.9 runtime (nodejs-mobile) serves the
#   web UI on 127.0.0.1:8790 and a WebView displays it. The scan engine,
#   AI analyst, tools, and reports all work from the phone.
#
# Requirements (all fetched automatically into .apkbuild/):
#   - nodejs-mobile prebuilt libnode.so (Node 22.9, arm64-v8a) — SHA-256 pinned
#   - Android build-tools r34 (aapt2, d8, zipalign, apksigner) + platform 34
#   - a C++ cross-compiler: zig via pip (preferred) or an Android NDK
#   - JDK (javac + keytool)
#
# Usage:
#   npm run build && bash scripts/build-mobile-apk.sh
#
# The APK is signed with apk/labscope-sideload.keystore (self-signed project
# key, password "labscope") so future builds upgrade in place on a device.
# This is a sideloading key — it is NOT a Play Store identity.

set -euo pipefail

cd "$(dirname "$0")/.."
ROOT="$PWD"
WORK="$ROOT/.apkbuild"
VER="$(node -p "require('./package.json').version")"
OUT_NAME="LabScope-mobile-${VER}-arm64.apk"

NODEJS_URL="https://github.com/Sportacandy/nodejs-mobile-prebuilt/releases/download/v22.9.0/nodejs-mobile-v22.9.0-arm64-v8a.tar.gz"
NODEJS_SHA="aee12e2a81e957c623888e695e975dad1e863ecb7fa97b9205bdb377641d5d67"
BT_URL="https://dl.google.com/android/repository/build-tools_r34-linux.zip"
PL_URL="https://dl.google.com/android/repository/platform-34-ext7_r03.zip"

mkdir -p "$WORK"
cd "$WORK"

fetch() { # fetch <url> <dest>
  if [ ! -f "$2" ]; then
    echo "Downloading $1"
    curl -fsSL -o "$2" "$1"
  fi
}

# ---- 1. toolchain -----------------------------------------------------------
fetch "$NODEJS_URL" nodejs-arm64.tar.gz
echo "$NODEJS_SHA  nodejs-arm64.tar.gz" | sha256sum -c -
[ -d nodejs-mobile-arm64-v8a ] || tar -xzf nodejs-arm64.tar.gz

fetch "$BT_URL" build-tools.zip
[ -d sdk-bt/android-14 ] || unzip -q build-tools.zip -d sdk-bt
fetch "$PL_URL" platform.zip
[ -d sdk-pl/android-34 ] || unzip -q platform.zip -d sdk-pl

BT="$WORK/sdk-bt/android-14"
AJ="$WORK/sdk-pl/android-34/android.jar"
export JAVA_HOME="${JAVA_HOME:-$(dirname "$(dirname "$(readlink -f "$(which javac)")")")}"

# zig (via pip) is the C++ cross-compiler for the JNI shim.
if ! python3 -c "import ziglang" 2>/dev/null; then
  pip install -q ziglang
fi
ZIG="python3 -m ziglang"

# ---- 2. build the Node bundle ----------------------------------------------
( cd "$ROOT" && npm run build )

# ---- 3. compile the JNI shim (aarch64) -------------------------------------
# compile and link are split: zig's default include set resolves node.h/v8.h,
# and -nostdlib at link time keeps the shim free of libc dependencies beyond
# chdir/mkdir/setenv (bionic provides those on every Android version).
rm -rf "$WORK/shim" && mkdir -p "$WORK/shim"
( cd "$WORK/shim"
  $ZIG c++ -c -fPIC -fno-stack-protector -fno-exceptions -fno-rtti -std=c++20 \
      -fno-sanitize=undefined -target aarch64-linux-musl \
      -I "$WORK/nodejs-mobile-arm64-v8a/include/node" \
      -I "$JAVA_HOME/include" -I "$JAVA_HOME/include/linux" \
      "$ROOT/android/shim.cc" -o shim.o
  $ZIG c++ -shared -nostdlib -target aarch64-linux-musl \
      shim.o "$WORK/nodejs-mobile-arm64-v8a/libnode.so" -o libnative.so )

# ---- 4. Java -> dex ---------------------------------------------------------
rm -rf classes dexout && mkdir classes dexout
javac --release 11 -encoding UTF-8 -cp "$AJ" -d classes \
  "$ROOT"/android/java/io/labscope/*.java
"$BT/d8" --release --min-api 24 --output dexout classes/io/labscope/*.class

# ---- 5. resources + manifest + assets ---------------------------------------
rm -rf compiled-res staging base.apk && mkdir compiled-res staging
"$BT/aapt2" compile "$ROOT/android/res/mipmap-xxxhdpi/ic_launcher.png" -o compiled-res/
mkdir -p staging/app
cp -r "$ROOT/dist" staging/app/dist
cp "$ROOT/package.json" staging/app/
"$BT/aapt2" link -o base.apk -I "$AJ" --manifest "$ROOT/android/AndroidManifest.xml" \
  compiled-res/*.flat -A staging --min-sdk-version 24 --target-sdk-version 34 -0 apk

# ---- 6. package natives + dex ----------------------------------------------
python3 - <<PY
import zipfile, shutil
shutil.copy("base.apk", "app-unsigned.apk")
z = zipfile.ZipFile("app-unsigned.apk", "a", zipfile.ZIP_DEFLATED)
z.write("dexout/classes.dex", "classes.dex")
z.write("shim/libnative.so", "lib/arm64-v8a/libnative.so")
z.write("nodejs-mobile-arm64-v8a/libnode.so", "lib/arm64-v8a/libnode.so")
z.write(ROOT + "/android/ndk-libs/arm64-v8a/libc++_shared.so", "lib/arm64-v8a/libc++_shared.so")
z.close()
PY

# ---- 7. align + sign --------------------------------------------------------
"$BT/zipalign" -f 4 app-unsigned.apk app-aligned.apk
mkdir -p "$ROOT/apk"
if [ ! -f "$ROOT/apk/labscope-sideload.keystore" ]; then
  keytool -genkeypair -keystore "$ROOT/apk/labscope-sideload.keystore" \
    -alias labscope -keyalg RSA -keysize 2048 -validity 10000 \
    -storepass labscope -keypass labscope \
    -dname "CN=LabScope Mobile, OU=LabScope, O=LabScope, C=MM"
fi
"$BT/apksigner" sign --ks "$ROOT/apk/labscope-sideload.keystore" \
  --ks-pass pass:labscope --key-pass pass:labscope \
  --out "$ROOT/apk/$OUT_NAME" app-aligned.apk

# ---- 8. verify --------------------------------------------------------------
"$BT/apksigner" verify --print-certs "$ROOT/apk/$OUT_NAME" | head -2
( cd "$ROOT/apk" && sha256sum "$OUT_NAME" > SHA256SUMS && cat SHA256SUMS )
echo "OK: apk/$OUT_NAME"
