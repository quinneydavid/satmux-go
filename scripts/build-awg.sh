#!/usr/bin/env bash
# Builds apple/AmneziaWG (amneziawg-go + the satmux glue) into SatmuxAWG.xcframework for the tunnel
# extensions: iOS devices (arm64), the iOS simulator (arm64 + x86_64) and macOS (arm64 + x86_64).
# Swift imports it as `SatmuxAWG` (C functions awg_start, awg_inject, ...; see cbridge/main.go).
#
#   scripts/build-awg.sh            -> build/awg/SatmuxAWG.xcframework
#
# Needs Xcode and Go (any Go >= 1.21 fetches the 1.25 toolchain go.mod asks for, GOTOOLCHAIN=auto).
set -euo pipefail
cd "$(dirname "$0")/.."
die() { echo "build-awg: $*" >&2; exit 1; }
# Go from PATH, else a per-user install from go.dev in ~/goroot/go or ~/go-sdk/go (a build
# user may not be able to use Homebrew).
for sdk in "$HOME/goroot/go" "$HOME/go-sdk/go"; do
  if ! command -v go >/dev/null && [ -x "$sdk/bin/go" ]; then PATH="$sdk/bin:$PATH"; fi
done
command -v go >/dev/null || die "Go not found: brew install go, or unpack https://go.dev/dl/ into ~/go-sdk"
command -v xcrun >/dev/null || die "Xcode command line tools not found"
OUT="$PWD/build/awg"
SRC="$PWD/apple/AmneziaWG"
rm -rf "$OUT" && mkdir -p "$OUT"
export GOTOOLCHAIN=auto CGO_ENABLED=1

slice() {   # name goos goarch sdk clang-target
  local name="$1" goos="$2" goarch="$3" sdk="$4" target="$5" sysroot
  sysroot=$(xcrun --sdk "$sdk" --show-sdk-path)
  echo "== $name ($goos/$goarch, $target)"
  (cd "$SRC" && GOOS="$goos" GOARCH="$goarch" CC="$(xcrun --sdk "$sdk" -f clang)" \
     CGO_CFLAGS="-isysroot $sysroot -target $target -O2" CGO_LDFLAGS="-isysroot $sysroot -target $target" \
     go build -trimpath -buildmode=c-archive -o "$OUT/$name/libsatmuxawg.a" ./cbridge)
}
slice ios-arm64      ios    arm64 iphoneos        arm64-apple-ios16.0
slice sim-arm64      ios    arm64 iphonesimulator arm64-apple-ios16.0-simulator
slice sim-x86_64     ios    amd64 iphonesimulator x86_64-apple-ios16.0-simulator
slice macos-arm64    darwin arm64 macosx          arm64-apple-macos13.0
slice macos-x86_64   darwin amd64 macosx          x86_64-apple-macos13.0

headers() {   # dir: the cgo header plus a module map, so Swift can `import SatmuxAWG`
  mkdir -p "$1/include"
  cp "$OUT/ios-arm64/libsatmuxawg.h" "$1/include/"
  printf 'module SatmuxAWG {\n    header "libsatmuxawg.h"\n    export *\n}\n' > "$1/include/module.modulemap"
}
mkdir -p "$OUT/ios" "$OUT/sim" "$OUT/macos"
cp "$OUT/ios-arm64/libsatmuxawg.a" "$OUT/ios/"
lipo -create "$OUT/sim-arm64/libsatmuxawg.a" "$OUT/sim-x86_64/libsatmuxawg.a" -output "$OUT/sim/libsatmuxawg.a"
lipo -create "$OUT/macos-arm64/libsatmuxawg.a" "$OUT/macos-x86_64/libsatmuxawg.a" -output "$OUT/macos/libsatmuxawg.a"
for d in ios sim macos; do headers "$OUT/$d"; done
xcodebuild -create-xcframework \
  -library "$OUT/ios/libsatmuxawg.a" -headers "$OUT/ios/include" \
  -library "$OUT/sim/libsatmuxawg.a" -headers "$OUT/sim/include" \
  -library "$OUT/macos/libsatmuxawg.a" -headers "$OUT/macos/include" \
  -output "$OUT/SatmuxAWG.xcframework"
echo "build-awg: $OUT/SatmuxAWG.xcframework"
