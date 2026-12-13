#!/usr/bin/env bash
# ShipOps' shared Mac runs this for the "ios" build (shipops build ios --ref <ref> --check|--upload).
# --check: tests and an unsigned build. --upload: signed iPhone and Mac apps sent to TestFlight.
set -euo pipefail
exec "$(dirname "$0")/build-apple.sh" "$@"
