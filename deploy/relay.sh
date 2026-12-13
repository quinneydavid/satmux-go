#!/bin/sh
# Installs a satmux relay from one release (Debian or Ubuntu with systemd):
#
#   curl -fsSL https://github.com/quinneydavid/satmux-go/releases/download/vX.Y.Z/relay.sh | sudo sh -s -- \
#     --pair CODE@vpn.example.com --relay-name NAME --admin-key KEY [--pair-pin PIN] [--admin-from CIDR]
#
# Downloads the relay bundle of the same release, checks it against the SHA-256 written into this
# file when the release was made, unpacks it and runs deploy/ground-relay.sh install with the
# arguments given (which puts the relay in /opt/satmux). The copy in the repository is a template:
# scripts/relay-release.py fills in the version, the bundle's checksum and where releases live.
# SATMUX_RELEASE_URL overrides that address (a mirror, or a file:// directory).
set -eu

VERSION="@VERSION@"
SHA256="@SHA256@"
RELEASES="@RELEASES@"

die() { echo "relay.sh: $*" >&2; exit 1; }

case "$VERSION$SHA256$RELEASES" in
  *@*) die "this is the template; use relay.sh from a release" ;;
esac

fetch() {
  if command -v curl >/dev/null; then curl -fsSL --retry 3 -o "$2" "$1"
  elif command -v wget >/dev/null; then wget -q -O "$2" "$1"
  else die "curl or wget needed"; fi
}

# One function, called on the last line: sh reads all of it from the pipe before anything runs.
main() {
  os_release="${SATMUX_OS_RELEASE:-/etc/os-release}"
  [ -r "$os_release" ] || die "Debian or Ubuntu needed"
  # shellcheck source=/dev/null
  os_id="$(. "$os_release" && echo "${ID:-} ${ID_LIKE:-}")"
  case " $os_id " in
    *" debian "* | *" ubuntu "*) ;;
    *) die "Debian or Ubuntu needed (this is ${os_id% })" ;;
  esac
  command -v apt-get >/dev/null || die "apt-get not found"
  command -v systemctl >/dev/null || die "systemd needed"
  [ "$(id -u)" = 0 ] || die "run as root (sudo sh -s -- ...)"

  bundle="satmux-relay-$VERSION.tar.gz"
  base="${SATMUX_RELEASE_URL:-$RELEASES/v$VERSION}"
  work="$(mktemp -d "${TMPDIR:-/var/tmp}/satmux-relay.XXXXXX")"
  trap 'rm -rf "$work"' EXIT

  echo "satmux $VERSION: downloading $bundle"
  fetch "$base/$bundle" "$work/$bundle" || die "cannot download $base/$bundle"
  command -v sha256sum >/dev/null || die "sha256sum not found"
  got="$(sha256sum "$work/$bundle" | cut -d' ' -f1)"
  [ "$got" = "$SHA256" ] || die "checksum mismatch for $bundle (expected $SHA256, got $got); nothing installed"

  mkdir "$work/x"
  tar -xzf "$work/$bundle" -C "$work/x" --no-same-owner
  [ -f "$work/x/satmux/deploy/ground-relay.sh" ] || die "$bundle: no deploy/ground-relay.sh inside"
  # The Rust relay in the bundle is built for x86_64; elsewhere satmux.py runs instead.
  [ "$(uname -m)" = x86_64 ] || rm -f "$work/x/satmux/satmux-relay"

  bash "$work/x/satmux/deploy/ground-relay.sh" install "$@" </dev/null
}

main "$@"
