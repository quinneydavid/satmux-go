#!/usr/bin/env bash
# The Rust app core (rust/satmux-tunnel) for the Apple apps, on the Mac (the build runner):
# apple/SatmuxKit/Rust/SatmuxRustCore.xcframework with iOS, the iOS simulator and macOS.
# SatmuxKit then offers SatmuxRust (RustTunnelEngine) to the apps.
#
#   scripts/build-rust-apple.sh            # needs Xcode and rustup (the toolchain in rust-toolchain.toml)
set -euo pipefail
cd "$(dirname "$0")/../rust"
[ "$(uname)" = Darwin ] || { echo "run this on the Mac" >&2; exit 2; }
command -v rustup >/dev/null || { echo "rustup needed: https://rustup.rs" >&2; exit 2; }
export IPHONEOS_DEPLOYMENT_TARGET=15.0 MACOSX_DEPLOYMENT_TARGET=12.0
targets=(aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios aarch64-apple-darwin x86_64-apple-darwin)
rustup target add "${targets[@]}" >/dev/null
for t in "${targets[@]}"; do
  cargo build --locked --release -p satmux-tunnel --target "$t"
done
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# The header and module map go in a folder named after the module: Xcode copies every static
# xcframework's headers into one include/ folder, and AmneziaWG's module.modulemap is already there.
mkdir -p "$work/headers/SatmuxRustCore" "$work/sim" "$work/mac"
cp satmux-tunnel/include/satmux_tunnel.h "$work/headers/SatmuxRustCore/"
printf 'module SatmuxRustCore {\n    header "satmux_tunnel.h"\n    export *\n}\n' > "$work/headers/SatmuxRustCore/module.modulemap"
lib=libsatmux_tunnel.a
lipo -create "target/aarch64-apple-ios-sim/release/$lib" "target/x86_64-apple-ios/release/$lib" -output "$work/sim/$lib"
lipo -create "target/aarch64-apple-darwin/release/$lib" "target/x86_64-apple-darwin/release/$lib" -output "$work/mac/$lib"
out=../apple/SatmuxKit/Rust/SatmuxRustCore.xcframework
rm -rf "$out"
xcodebuild -create-xcframework \
  -library "target/aarch64-apple-ios/release/$lib" -headers "$work/headers" \
  -library "$work/sim/$lib" -headers "$work/headers" \
  -library "$work/mac/$lib" -headers "$work/headers" \
  -output "$out"
echo "built $out (core $(grep -m1 '^version' Cargo.toml | cut -d'"' -f2))"
