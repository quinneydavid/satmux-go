#!/usr/bin/env bash
# Builds apple/AmneziaWG (amneziawg-go + the satmux glue, the same code the Apple apps use) as
# libsatmuxawg.so for the Android app, one per ABI, into android/app/src/main/jniLibs/<abi>/.
# The Rust core (satmux-android) opens it by name at run time for the VPNs on this device.
#
#   scripts/build-awg-android.sh          -> jniLibs/arm64-v8a, jniLibs/x86_64
#   scripts/build-awg-android.sh --host   -> rust/target/awg/libsatmuxawg.so (this machine, for tests)
#
# Runs in the Android build image (make android): Go and the NDK (ANDROID_NDK_HOME).
set -euo pipefail
cd "$(dirname "$0")/.."
SRC="$PWD/apple/AmneziaWG"
export CGO_ENABLED=1 GOFLAGS=-trimpath GOTOOLCHAIN=local

if [ "${1:-}" = "--host" ]; then
  mkdir -p rust/target/awg
  (cd "$SRC" && go build -buildmode=c-shared -ldflags="-s -w" -o "$OLDPWD/rust/target/awg/libsatmuxawg.so" ./cbridge)
  rm -f rust/target/awg/libsatmuxawg.h
  exit 0
fi

: "${ANDROID_NDK_HOME:?ANDROID_NDK_HOME not set}"
BIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
API=26
for pair in arm64-v8a:arm64:aarch64-linux-android x86_64:amd64:x86_64-linux-android; do
  IFS=: read -r abi goarch triple <<<"$pair"
  out="$PWD/android/app/src/main/jniLibs/$abi"
  mkdir -p "$out"
  # 16 KB pages (Android 15+ devices; Play requires it)
  (cd "$SRC" && GOOS=android GOARCH="$goarch" CC="$BIN/$triple$API-clang" \
     go build -buildmode=c-shared -ldflags="-s -w -extldflags=-Wl,-z,max-page-size=16384" \
     -o "$out/libsatmuxawg.so" ./cbridge)
  rm -f "$out/libsatmuxawg.h"
done
