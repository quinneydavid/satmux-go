#!/usr/bin/env bash
# Build the satmux iOS/iPadOS and macOS apps on a Mac, and optionally
# upload them to App Store Connect / TestFlight.
#
#   scripts/build-apple.sh --check                 # SatmuxKit tests, the Swift engine over Apple TLS against a
#                                                  # real relay, and an unsigned build of both apps
#   scripts/build-apple.sh --archive               # signed archives + .ipa/.pkg in build/apple/export-*
#   scripts/build-apple.sh --upload                # signed archives, uploaded to TestFlight
#   scripts/build-apple.sh --upload --platform ios # just one platform (ios | macos | all)
#   scripts/build-apple.sh --check --rust          # with the Rust core (Rust Engine in Advanced): builds
#                                                  # apple/SatmuxKit/Rust/SatmuxRustCore.xcframework first
#                                                  # and runs it against a real relay. Needs rustup.
# An existing xcframework is built in without --rust too; delete apple/SatmuxKit/Rust to leave it out.
#
# Needs: Xcode 16 or newer (xcode-select), Homebrew (to install xcodegen once).
# Signing (--archive / --upload) needs, in the environment or apple/App/Config/Local.xcconfig:
#   SATMUX_TEAM_ID      Apple Developer team id, e.g. ABCDE12345
#   SATMUX_BUNDLE_ID    bundle id registered for the app, e.g. com.yourname.satmux
#                       (the tunnel extension is <bundle id>.tunnel)
# and an App Store Connect API key (Users and Access > Integrations > App Store Connect API) with the
# Admin role: only Admin team keys get cloud-managed distribution certificate access, and a key's
# access cannot be changed after it is created. With it xcodebuild can
# sign and upload without an interactive login. The team needs a registered device per platform (an
# iPhone/iPad for iOS, a Mac for macOS; the build Mac itself works): the archive is signed for
# development, then the export re-signs it for App Store distribution.
#   ASC_KEY_ID, ASC_ISSUER_ID, ASC_KEY_PATH   (path to the AuthKey_XXXX.p8 file)
# Build number: SATMUX_BUILD_NUMBER, default the UTC time of the build as YYMMDD.1HHMM (e.g. 261203.11405; the leading 1 keeps App Store Connect from dropping a leading zero).
# It must grow with every upload; a commit count did not (squash merges and short branches counted less
# than an earlier upload). Two parts, each small enough for Apple's limits, compared part by part.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR="$ROOT/apple/App"
KIT_DIR="$ROOT/apple/SatmuxKit"
OUT="$ROOT/build/apple"
MODE=check
PLATFORM=all
RUST=0

while [ $# -gt 0 ]; do
  case "$1" in
    --check) MODE=check ;;
    --archive) MODE=archive ;;
    --upload) MODE=upload ;;
    --platform) PLATFORM="$2"; shift ;;
    --rust) RUST=1 ;;
    -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

die() { echo "build-apple: $*" >&2; exit 1; }
step() { printf '\n==> %s\n' "$*"; }

[ "$(uname)" = Darwin ] || die "run this on a Mac with Xcode"
command -v xcodebuild >/dev/null || die "xcodebuild not found: install Xcode and run xcode-select -s /Applications/Xcode.app"
XCODE_MAJOR=$(xcodebuild -version | awk 'NR==1{split($2,v,"."); print v[1]}')
[ "${XCODE_MAJOR:-0}" -ge 16 ] || die "Xcode 16 or newer needed (found $(xcodebuild -version | head -1))"
if ! command -v xcodegen >/dev/null; then
  command -v brew >/dev/null || die "xcodegen missing and no Homebrew: brew install xcodegen"
  step "installing xcodegen"
  brew install xcodegen
fi

VERSION="$(tr -d '[:space:]' < "$ROOT/VERSION")"
BUILD_NUMBER="${SATMUX_BUILD_NUMBER:-$(date -u +%y%m%d.1%H%M)}"
mkdir -p "$OUT"

if [ "$RUST" = 1 ]; then
  step "building SatmuxRustCore.xcframework (Rust core)"
  "$ROOT/scripts/build-rust-apple.sh" >"$OUT/build-rust.log" 2>&1 || { tail -n 30 "$OUT/build-rust.log" >&2; die "build-rust-apple.sh failed (log $OUT/build-rust.log)"; }
  # SatmuxKit's manifest looks for the xcframework when it loads; drop cached builds so SwiftPM and
  # Xcode read it again.
  rm -rf "$OUT/DerivedData/SourcePackages" "$KIT_DIR/.build"
fi

step "SatmuxKit: swift test (protocol vectors, carrier pool)"
(cd "$KIT_DIR" && swift test)

step "Swift engine over Network.framework TLS + pinning against a real relay (satmux-probe --transport nw)"
PY=""
for cand in "$(command -v uv >/dev/null && echo "uv run -q --python 3.12 python")" /opt/homebrew/bin/python3 /usr/local/bin/python3 python3; do
  [ -n "$cand" ] || continue
  if $cand -c 'import ssl, sys; sys.exit(not (ssl.HAS_TLSv1_3 and sys.version_info >= (3, 9)))' 2>/dev/null; then PY="$cand"; break; fi
done
if [ -z "$PY" ]; then
  echo "warning: no Python with TLS 1.3 found (brew install python, or install uv); skipping the live relay test" >&2
else
  (cd "$KIT_DIR" && swift build --product satmux-probe)
  $PY "$ROOT/tests/probe_harness.py" "$KIT_DIR/.build/debug/satmux-probe" \
    --profile '{profile}' --connect '{relay}' --echo '{echo}' --carriers 3 --transport nw
  if [ -d "$KIT_DIR/Rust/SatmuxRustCore.xcframework" ]; then
    step "Rust core from Swift against a real relay (satmux-rust-probe)"
    (cd "$KIT_DIR" && swift build --product SatmuxRustProbe)
    $PY "$ROOT/tests/probe_harness.py" "$KIT_DIR/.build/debug/SatmuxRustProbe" \
      --profile '{profile}' --relay '{relay}' --echo '{echo}'
  fi
fi

# AmneziaWG (Go) for the tunnel extensions: rebuilt when missing or older than its sources.
AWG="$ROOT/build/awg/SatmuxAWG.xcframework"
if [ ! -d "$AWG" ] || [ -n "$(find "$ROOT/apple/AmneziaWG" -newer "$AWG/Info.plist" -name '*.go' -o -newer "$AWG/Info.plist" -name go.mod | head -1)" ]; then
  step "building SatmuxAWG.xcframework (Go)"
  "$ROOT/scripts/build-awg.sh" >"$OUT/build-awg.log" 2>&1 || { tail -n 30 "$OUT/build-awg.log" >&2; die "build-awg.sh failed (log $OUT/build-awg.log)"; }
fi

step "generating Satmux.xcodeproj (xcodegen)"
(cd "$APP_DIR" && xcodegen generate --quiet)
PROJECT="$APP_DIR/Satmux.xcodeproj"

platforms=()
case "$PLATFORM" in
  all) platforms=(ios macos) ;;
  ios|macos) platforms=("$PLATFORM") ;;
  *) die "--platform must be ios, macos or all" ;;
esac

scheme_for() { [ "$1" = ios ] && echo Satmux-iOS || echo Satmux-macOS; }

if [ "$MODE" = check ]; then
  for p in "${platforms[@]}"; do
    if [ "$p" = ios ]; then dest='generic/platform=iOS Simulator'; else dest='generic/platform=macOS'; fi
    step "compile check: $(scheme_for "$p") ($dest, unsigned)"
    log="$OUT/check-$p.log"
    # The full log goes to a file and decides the result: a non-zero exit OR a "BUILD FAILED" line
    # fails the check (a pipe into tail once let a failed build report success).
    rc=0
    xcodebuild -project "$PROJECT" -scheme "$(scheme_for "$p")" -configuration Debug -destination "$dest" \
      -derivedDataPath "$OUT/DerivedData" CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO build >"$log" 2>&1 || rc=$?
    if [ "$rc" -ne 0 ] || grep -q "BUILD FAILED" "$log"; then
      grep -E "error:|BUILD FAILED" "$log" | head -n 40 >&2
      die "compile check FAILED: $(scheme_for "$p") (exit $rc; full log $log)"
    fi
    tail -n 5 "$log"
  done
  step "compile check passed (version $VERSION)"
  exit 0
fi

TEAM="${SATMUX_TEAM_ID:-}"
BUNDLE="${SATMUX_BUNDLE_ID:-}"
[ -n "$TEAM" ] || die "set SATMUX_TEAM_ID (Apple Developer team id) and SATMUX_BUNDLE_ID"
overrides=(MARKETING_VERSION="$VERSION" CURRENT_PROJECT_VERSION="$BUILD_NUMBER" DEVELOPMENT_TEAM="$TEAM")
[ -n "$BUNDLE" ] && overrides+=(SATMUX_BUNDLE_ID="$BUNDLE")
# The archive is signed automatically for development (that profile needs a registered device of the
# platform: an iPhone/iPad for iOS, a Mac for macOS); the export step below re-signs it for distribution.

auth=(-allowProvisioningUpdates)
if [ -n "${ASC_KEY_ID:-}" ]; then
  [ -n "${ASC_ISSUER_ID:-}" ] && [ -f "${ASC_KEY_PATH:-}" ] || die "ASC_KEY_ID needs ASC_ISSUER_ID and ASC_KEY_PATH (.p8 file)"
  auth+=(-authenticationKeyID "$ASC_KEY_ID" -authenticationKeyIssuerID "$ASC_ISSUER_ID" -authenticationKeyPath "$ASC_KEY_PATH")
elif [ "$MODE" = upload ]; then
  die "--upload needs an App Store Connect API key: ASC_KEY_ID, ASC_ISSUER_ID, ASC_KEY_PATH"
fi

export_plist() {   # destination (export | upload) -> path of the ExportOptions plist
  local plist="$OUT/ExportOptions-$1.plist"
  cat > "$plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>method</key><string>app-store-connect</string>
  <key>destination</key><string>$1</string>
  <key>signingStyle</key><string>automatic</string>
  <key>teamID</key><string>$TEAM</string>
  <key>manageAppVersionAndBuildNumber</key><false/>
  <key>uploadSymbols</key><true/>
</dict>
</plist>
PLIST
  echo "$plist"
}

# A bundle must carry the VPN entitlement and the shared keychain group of this team, else the tunnel
# would fail to start on the device (the upload itself would not complain).
check_entitlements() {   # bundle, label, [dist: also require an Apple Distribution signature]
  local tmp group
  tmp="$OUT/entitlements-check.plist"
  codesign -d --entitlements - --xml "$1" > "$tmp" 2>/dev/null || die "$2: cannot read the code signature of $1"
  plutil -convert xml1 "$tmp" 2>/dev/null || die "$2: no entitlements in the signature of $1"
  grep -q "packet-tunnel-provider" "$tmp" || die "$2: no Network Extension (packet-tunnel-provider) entitlement"
  group="$(plutil -extract keychain-access-groups.0 raw -o - "$tmp" 2>/dev/null || true)"
  rm -f "$tmp"
  case "$group" in
    "$TEAM".*.shared) ;;
    *) die "$2: keychain group is '$group', expected $TEAM.<bundle id>.shared" ;;
  esac
  if [ "${3:-}" = dist ]; then
    # Capture first: `codesign | grep -q` fails under pipefail when grep exits early (SIGPIPE).
    local sig
    sig="$(codesign -dvv "$1" 2>&1 || true)"
    grep -q "^Authority=Apple Distribution" <<<"$sig" \
      || die "$2: not signed with an Apple Distribution certificate ($(grep -m1 '^Authority=' <<<"$sig" || echo 'no authority'))"
  fi
  echo "  ok: $2 ($group)"
}

check_bundles() {   # app path, label, [dist]
  check_entitlements "$1" "$2 app" "${3:-}"
  local ext
  ext="$(find "$1" -maxdepth 4 -name 'SatmuxTunnel.appex' | head -1)"   # not the widget extension
  [ -n "$ext" ] || die "$2: no tunnel extension inside $1"
  check_entitlements "$ext" "$2 tunnel extension" "${3:-}"
}

for p in "${platforms[@]}"; do
  scheme="$(scheme_for "$p")"
  if [ "$p" = ios ]; then dest='generic/platform=iOS'; else dest='generic/platform=macOS'; fi
  archive="$OUT/$scheme.xcarchive"
  step "archive $scheme $VERSION ($BUILD_NUMBER)"
  rm -rf "$archive"
  xcodebuild -project "$PROJECT" -scheme "$scheme" -configuration Release -destination "$dest" \
    -archivePath "$archive" -derivedDataPath "$OUT/DerivedData" "${auth[@]}" "${overrides[@]}" archive | tail -n 20
  check_bundles "$(find "$archive/Products/Applications" -maxdepth 1 -name '*.app' | head -1)" "archived $p"

  step "export $scheme for App Store Connect (distribution signing)"
  rm -rf "$OUT/export-$p"
  xcodebuild -exportArchive -archivePath "$archive" -exportPath "$OUT/export-$p" \
    -exportOptionsPlist "$(export_plist export)" "${auth[@]}" | tail -n 20
  unpacked="$OUT/export-$p/unpacked"
  rm -rf "$unpacked" && mkdir -p "$unpacked"
  if [ "$p" = ios ]; then
    ipa="$(find "$OUT/export-$p" -maxdepth 1 -name '*.ipa' | head -1)"
    [ -n "$ipa" ] || die "no .ipa exported"
    (cd "$unpacked" && unzip -q "$ipa")
    check_bundles "$(find "$unpacked/Payload" -maxdepth 1 -name '*.app' | head -1)" "exported iOS" dist
  else
    pkg="$(find "$OUT/export-$p" -maxdepth 1 -name '*.pkg' | head -1)"
    [ -n "$pkg" ] || die "no .pkg exported (needs a Mac Installer Distribution certificate)"
    pkgsig="$(pkgutil --check-signature "$pkg" 2>&1 || true)"
    grep -q "3rd Party Mac Developer Installer\|Mac Installer Distribution" <<<"$pkgsig" \
      || die ".pkg is not signed with a Mac Installer Distribution certificate"
    pkgutil --expand-full "$pkg" "$unpacked/pkg" >/dev/null
    check_bundles "$(find "$unpacked/pkg" -maxdepth 6 -name '*.app' | head -1)" "exported macOS" dist
  fi

  if [ "$MODE" = upload ]; then
    step "upload $scheme to App Store Connect"
    xcodebuild -exportArchive -archivePath "$archive" -exportPath "$OUT/upload-$p" \
      -exportOptionsPlist "$(export_plist upload)" "${auth[@]}" | tail -n 20
  fi
done

if [ "$MODE" = upload ]; then
  step "uploaded $VERSION ($BUILD_NUMBER) to App Store Connect; TestFlight shows it after processing"
else
  step "exported and checked: $OUT/export-*"
fi
