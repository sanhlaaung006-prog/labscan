# Vendored Android NDK runtime

`arm64-v8a/libc++_shared.so` — the LLVM libc++ shared runtime from the
**Android NDK r26d** (Apache License 2.0, extracted from
`toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib/aarch64-linux-android/libc++_shared.so`).

It is vendored here because the embedded Node.js engine (`libnode.so`,
nodejs-mobile) links against it and every build would otherwise need to
download the full 668 MB NDK just for this one 1.8 MB file.

First shipped in LabScope Mobile 16.4.1 — 16.4 omitted it, which crashed
the app at launch on every device (`UnsatisfiedLinkError: libc++_shared.so`).
