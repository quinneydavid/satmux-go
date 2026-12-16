#!/bin/sh
# Signed Android builds with the key ShipOps keeps in Vault (delivered to ~/.config/shipops/secrets.env).
#   scripts/android-signed.sh apk      release APK  (make android-apk)
#   scripts/android-signed.sh bundle   Play bundle  (make android-release)
# The keystore is written to a private temp file for the build and removed afterwards; nothing is
# printed. Checks the signed APK's certificate against ANDROID_APP_SATMUX_CERT_SHA256.
set -eu
what=${1:-apk}
secrets=${SATMUX_SECRETS:-$HOME/.config/shipops/secrets.env}
[ -r "$secrets" ] || { echo "no $secrets (approve the Android key delivery in ShipOps)" >&2; exit 1; }
set -a; . "$secrets"; set +a
: "${ANDROID_APP_SATMUX_KEYSTORE_B64:?missing in secrets.env}" "${ANDROID_APP_SATMUX_KEYSTORE_PASSWORD:?}" "${ANDROID_APP_SATMUX_KEY_ALIAS:?}"
umask 077
tmp=$(mktemp -d "${TMPDIR:-$HOME/.cache/tmp}/satmux-sign.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM
printf '%s' "$ANDROID_APP_SATMUX_KEYSTORE_B64" | base64 -d > "$tmp/upload.p12"
export SATMUX_UPLOAD_KEYSTORE="$tmp/upload.p12" SATMUX_UPLOAD_STORE_TYPE=pkcs12 \
  SATMUX_UPLOAD_STORE_PASSWORD="$ANDROID_APP_SATMUX_KEYSTORE_PASSWORD" \
  SATMUX_UPLOAD_KEY_PASSWORD="$ANDROID_APP_SATMUX_KEYSTORE_PASSWORD" \
  SATMUX_UPLOAD_KEY_ALIAS="$ANDROID_APP_SATMUX_KEY_ALIAS"
case "$what" in
  apk) make android-apk ;;
  bundle) make android-release ;;
  *) echo "usage: $0 apk|bundle" >&2; exit 2 ;;
esac
if [ "$what" = apk ] && [ -n "${ANDROID_APP_SATMUX_CERT_SHA256:-}" ]; then
  apk=$(ls android/app/build/outputs/apk/release/app-release*.apk | head -1)
  want=$(printf '%s' "$ANDROID_APP_SATMUX_CERT_SHA256" | tr -d ': ' | tr 'A-F' 'a-f')
  got=$(docker run --rm -v "$PWD/$(dirname "$apk")":/a "${ANDROID_IMAGE:-satmux-android:dev}" sh -c \
        'a=$(ls "$ANDROID_HOME"/build-tools/*/apksigner | tail -1); "$a" verify --print-certs "/a/$0"' "$(basename "$apk")" \
        | sed -n 's/.*certificate SHA-256 digest: //p' | head -1)
  [ "$got" = "$want" ] || { echo "signed with the wrong key (or not signed)" >&2; exit 1; }
  echo "signed: $apk"
fi
