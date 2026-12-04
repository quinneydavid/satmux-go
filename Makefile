# CI calls `make lint` and `make test`. Python parts need only uv; Swift parts run in Docker.
# uv is installed on first use when the CI runner does not have it.
UV := $(shell command -v uv 2>/dev/null || echo $(HOME)/.local/bin/uv)
PYTEST = $(UV) run -q --with pytest --with pyyaml pytest -q --basetemp=.pytest-tmp
RUFF = $(UV) run -q --with ruff ruff
SWIFT_IMAGE ?= swift:6.1-noble
SWIFTLINT_IMAGE ?= ghcr.io/realm/swiftlint:0.59.1

.PHONY: test lint test-root vectors swift-test swift-lint swift-probe-test image uv relay-userdata awg-test

uv:
	@test -x "$(UV)" || curl -LsSf https://astral.sh/uv/install.sh | sh

test: uv
	$(PYTEST) tests

lint: uv
	$(RUFF) check satmux.py satmuxctl.py scripts/relay-userdata.py tests bin/satmux-get bin/satmux-bench
	python3 -m py_compile satmux.py satmuxctl.py

# Real kernel TUN + NAT (needs sudo, /dev/net/tun, internet).
test-root: uv
	SATMUX_ROOT_TESTS=1 $(PYTEST) tests/test_tun_root.py

# Regenerate the shared protocol vectors after a deliberate protocol change.
vectors: uv
	PYTHONPATH=.:tests $(UV) run -q --with pytest python tests/test_units.py --write

# Swift package (protocol core) build + tests on Linux, in Docker.
swift-test:
	docker run --rm -v "$(CURDIR)":/src -w /src/apple/SatmuxKit $(SWIFT_IMAGE) \
	  bash -c 'swift build --build-path /tmp/.build && swift test --build-path /tmp/.build'

swift-lint:
	docker run --rm -v "$(CURDIR)/apple":/apple -w /apple $(SWIFTLINT_IMAGE) swiftlint lint --strict

# Swift client core against a real satmux.py relay (handshake, stream, packet mode).
swift-probe-test:
	tests/swift_probe.sh

image:
	docker build -t satmux:dev .

# cloud-init user-data for a relay VM rebuild, with one release inside (see README, "Relay VM").
# make relay-userdata REF=v0.3.1 ARGS="--host relay.example.com --alt-port 8444 --keys phone --state-disk /dev/sdb"
relay-userdata:
	@python3 scripts/relay-userdata.py --ref $(REF) $(ARGS)

# AmneziaWG glue (Go): unit tests and a real AmneziaWG 2.0 handshake, direct and carried. Uses a local
# Go (>= 1.21; fetches 1.25) or the golang image.
awg-test:
	@if command -v go >/dev/null; then cd apple/AmneziaWG && GOTOOLCHAIN=auto go vet ./... && GOTOOLCHAIN=auto go test -count=1 ./satmuxawg; \
	else docker run --rm -v "$(CURDIR)/apple/AmneziaWG":/src -w /src -e GOTOOLCHAIN=auto golang:1.24 sh -c 'go vet ./... && go test -count=1 ./satmuxawg'; fi
