#!/usr/bin/env bash
# Build the Swift client core on Linux (Docker) and run satmux-probe against a real relay.
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE="${SWIFT_IMAGE:-swift:6.1-noble}"
docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD":/src -w /src/apple/SatmuxKit "$IMAGE" \
  swift build --product satmux-probe
python3 tests/probe_harness.py docker run --rm --network host -u "$(id -u):$(id -g)" -v "$PWD":/src "$IMAGE" \
  /src/apple/SatmuxKit/.build/debug/satmux-probe --profile '{profile}' --connect '{connect}' --echo '{echo}' --carriers 3
