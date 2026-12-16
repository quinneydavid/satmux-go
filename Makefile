# CI calls `make lint` and `make test`. Python parts need only uv; Swift parts run in Docker.
# uv is installed on first use when the CI runner does not have it.
UV := $(shell command -v uv 2>/dev/null || echo $(HOME)/.local/bin/uv)
PYTEST = $(UV) run -q --with pytest --with pyyaml pytest -q --basetemp=.pytest-tmp
RUFF = $(UV) run -q --with ruff ruff
SWIFT_IMAGE ?= swift:6.1-noble
SWIFTLINT_IMAGE ?= ghcr.io/realm/swiftlint:0.59.1

.PHONY: windows android android-image android-test android-lab android-lab-connect android-release test test-rust-relay rust-relay swift-rust-test lint test-root vectors swift-test swift-lint swift-probe-test image uv relay-userdata relay-release awg-test rust-image rust-test rust-lint rust-router

uv:
	@test -x "$(UV)" || curl -LsSf https://astral.sh/uv/install.sh | sh

test: uv
	$(PYTEST) tests
	$(MAKE) -s test-rust-relay

# The relay suites again, against the Rust relay (rust/satmux-relay), the app core probe, and the router page API
# tests against the Rust API (rust/satmux-routerapi). Uses cargo when installed, else the Rust image; skipped when
# neither is there.
RUST_TESTED = -p satmux-relay -p satmux-tunnel -p satmux-routerapi -p satmux-android -p satmux-client -p satmux-windows
RELAY_TESTS = tests/test_protocol.py tests/test_v5.py tests/test_keyring_push.py tests/test_stats.py \
  tests/test_authority.py tests/test_pairing.py tests/test_client_e2e.py tests/test_vpns.py tests/test_openvpn.py
test-rust-relay: uv
	@if command -v cargo >/dev/null; then cd rust && cargo test -q --locked $(RUST_TESTED) && cargo build -q --locked --release $(RUST_TESTED); \
	elif command -v docker >/dev/null; then $(MAKE) -s rust-image && $(RUST_RUN) sh -c 'cargo test -q --locked $(RUST_TESTED) && cargo build -q --locked --release $(RUST_TESTED)'; \
	else echo "no cargo or docker: Rust relay not tested"; exit 0; fi
	SATMUX_RELAY=$(CURDIR)/rust/target/release/satmux-relay $(PYTEST) $(RELAY_TESTS)
	SATMUX_ROUTERAPI=$(CURDIR)/rust/target/release/satmux-routerapi $(PYTEST) tests/test_routerapi.py
	mkdir -p .pytest-tmp
	SATMUX_RELAY=$(CURDIR)/rust/target/release/satmux-relay TMPDIR=$(CURDIR)/.pytest-tmp python3 tests/probe_harness.py \
	  rust/target/release/satmux-tunnel-probe --profile '{profile}' --relay '{relay}' --echo '{echo}'
	SATMUX_RELAY=$(CURDIR)/rust/target/release/satmux-relay TMPDIR=$(CURDIR)/.pytest-tmp python3 tests/probe_harness.py \
	  rust/target/release/satmux-android-probe --profile '{profile}' --relay '{relay}'

lint: uv
	$(RUFF) check satmux.py satmuxctl.py starlink.py scripts/relay-userdata.py scripts/relay-release.py tests bin/satmux-get bin/satmux-bench router/openwrt/satmux/files/usr/share/satmux/routerapi.py
	python3 -m py_compile satmux.py satmuxctl.py starlink.py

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

# The Rust app core from Swift (RustTunnelEngine) against a real relay, on Linux: the Rust library,
# RustCoreTests with the core built in, then satmux-rust-probe in the Swift image through tests/probe_harness.py.
swift-rust-test: rust-image
	$(RUST_RUN) cargo build -q --locked --release -p satmux-tunnel
	docker run --rm -v "$(CURDIR)":/src -w /src/apple/SatmuxKit -e SATMUX_RUST_LIB=/src/rust/target/release $(SWIFT_IMAGE) \
	  bash -c 'swift build --build-path /tmp/.build --product SatmuxRustProbe && cp /tmp/.build/debug/SatmuxRustProbe /src/rust/target/satmux-rust-probe \
	    && swift test --build-path /tmp/.build --filter RustCoreTests'
	mkdir -p .pytest-tmp
	TMPDIR=$(CURDIR)/.pytest-tmp python3 tests/probe_harness.py docker run --rm --network host -v "$(CURDIR)":/src $(SWIFT_IMAGE) \
	  /src/rust/target/satmux-rust-probe --profile '{profile}' --relay '{relay}' --echo '{echo}'

swift-lint:
	docker run --rm -v "$(CURDIR)/apple":/apple -w /apple $(SWIFTLINT_IMAGE) swiftlint lint --strict

# Swift client core against a real satmux.py relay (handshake, stream, packet mode).
swift-probe-test:
	tests/swift_probe.sh

image:
	docker build -t satmux:dev .

# cloud-init user-data for a relay VM rebuild, with one release inside (see README, "Relay VM").
# make relay-userdata REF=v0.3.1 ARGS="--host relay.example.com --alt-port 8444 --keys phone --state-disk /dev/sdb"
# RUST=1: with the Rust relay (build it from the same tag first: make rust-relay); else satmux.py.
RELAY_BIN = rust/target/x86_64-unknown-linux-musl/release/satmux-relay
relay-userdata:
	@python3 scripts/relay-userdata.py --ref $(REF) $(if $(RUST),--relay-bin $(RELAY_BIN)) $(ARGS)

# AmneziaWG glue (Go): unit tests and a real AmneziaWG 2.0 handshake, direct and carried. Uses a local
# Go (>= 1.21; fetches 1.25) or the golang image.
awg-test:
	@if command -v go >/dev/null; then cd apple/AmneziaWG && GOTOOLCHAIN=auto go vet ./... && GOTOOLCHAIN=auto go test -count=1 ./satmuxawg; \
	else docker run --rm -v "$(CURDIR)/apple/AmneziaWG":/src -w /src -e GOTOOLCHAIN=auto golang:1.24 sh -c 'go vet ./... && go test -count=1 ./satmuxawg'; fi

# The relay install files for this commit in dist/ (the release workflow attaches them to v* releases):
# make relay-release [REPO=owner/name] [RUST=1]
REPO ?= quinneydavid/satmux-go
relay-release:
	python3 scripts/relay-release.py --repo $(REPO) $(if $(RUST),--relay-bin $(RELAY_BIN)) --out dist

# Rust workspace (rust/): core crate and probe, in Docker with the pinned nightly.
RUST_IMAGE ?= satmux-rust:dev
CARGO_CACHE ?= $(HOME)/.cache/satmux-cargo
RUST_RUN = mkdir -p "$(CARGO_CACHE)" && docker run --rm -u "$$(id -u):$$(id -g)" -e HOME=/tmp \
  -v "$(CURDIR)":/repo -v "$(CARGO_CACHE)":/usr/local/cargo/registry -w /repo/rust $(RUST_IMAGE)
PROBE = python3 tests/probe_harness.py rust/target/release/satmux-probe --profile '{profile}' --relay '{relay}' --echo '{echo}'
ROUTER_ENV = CFLAGS_mipsel_unknown_linux_musl="-mcpu=mips32r2+soft_float" \
  CARGO_TARGET_MIPSEL_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C link-arg=-mcpu=mips32r2+soft_float -C target-cpu=mips32r2"

rust-image:
	docker build -q -t $(RUST_IMAGE) rust

# Unit tests, the shared vectors, then the probe against a real satmux.py relay (v5 and v4).
rust-test: rust-image
	$(RUST_RUN) sh -c 'cargo test -q --locked && cargo build -q --locked --release -p satmux-probe'
	mkdir -p .pytest-tmp
	TMPDIR=$(CURDIR)/.pytest-tmp $(PROBE) --carriers 3
	SATMUX_PROBE_PROTO=4 TMPDIR=$(CURDIR)/.pytest-tmp $(PROBE) --carriers 2
	$(RUST_RUN) cargo build -q --locked --release -p satmux-tunnel
	TMPDIR=$(CURDIR)/.pytest-tmp python3 tests/probe_harness.py rust/target/release/satmux-tunnel-probe --profile '{profile}' --relay '{relay}' --echo '{echo}'

rust-lint: rust-image
	$(RUST_RUN) sh -c 'cargo fmt --check && cargo clippy -q --locked --all-targets -- -D warnings'

# The Rust relay for x86_64 Linux VMs, static (musl): rust/target/x86_64-unknown-linux-musl/release/satmux-relay
rust-relay: rust-image
	$(RUST_RUN) cargo zigbuild --locked --release --target x86_64-unknown-linux-musl -p satmux-relay

# Static binaries for the GL-MG1300 travel router (mipsel, soft-float, musl). The router page API must stay small
# (flash): ROUTERAPI_MAX bytes stripped.
ROUTERAPI_MAX ?= 1500000
rust-router: rust-image
	$(RUST_RUN) env $(ROUTER_ENV) cargo zigbuild --locked --release --target mipsel-unknown-linux-musl -Z build-std=std,panic_abort -p satmux-client -p satmux-probe -p satmux-routerapi
	@n=$$(wc -c < rust/target/mipsel-unknown-linux-musl/release/satmux-routerapi); echo "satmux-routerapi: $$n bytes (at most $(ROUTERAPI_MAX))"; \
	  test $$n -le $(ROUTERAPI_MAX)

# Android app (android/): the Rust core for Android (cargo-ndk), then Gradle, in Docker.
ANDROID_IMAGE ?= satmux-android:dev
GRADLE_CACHE ?= $(HOME)/.cache/satmux-gradle
GO_CACHE ?= $(HOME)/.cache/satmux-go
ANDROID_DOCKER = docker run --rm -u "$$(id -u):$$(id -g)" -e HOME=/tmp -e GRADLE_USER_HOME=/gradle \
  -e GOMODCACHE=/gocache/mod -e GOCACHE=/gocache/build \
  -v "$(CURDIR)":/repo -v "$(CARGO_CACHE)":/usr/local/cargo/registry -v "$(GRADLE_CACHE)":/gradle \
  -v "$(GO_CACHE)":/gocache -w /repo
ANDROID_RUN = mkdir -p "$(CARGO_CACHE)" "$(GRADLE_CACHE)" "$(GO_CACHE)" && $(ANDROID_DOCKER) $(ANDROID_IMAGE)
# The Rust core and amneziawg-go (libsatmuxawg.so) for both ABIs, into android/app/src/main/jniLibs.
ANDROID_NATIVE = cd rust && cargo ndk --platform 26 -t arm64-v8a -t x86_64 -o ../android/app/src/main/jniLibs \
  build --locked --release -p satmux-android && cd .. && scripts/build-awg-android.sh
GRADLE = gradle --no-daemon -q -p android

android-image:
	docker build -q -t $(ANDROID_IMAGE) android

# Windows: satmux.exe (tray app), satmux-cli.exe and wintun.dll in dist/satmux-windows-<version>.zip
windows: rust-image
	$(RUST_RUN) sh -c 'CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
	  cargo build -q --locked --release --target x86_64-pc-windows-gnu -p satmux-windows'
	python3 scripts/package-windows.py

# Debug APK: android/app/build/outputs/apk/debug/app-debug.apk
android: android-image
	$(ANDROID_RUN) sh -c '$(ANDROID_NATIVE) && $(GRADLE) assembleDebug'
	@ls -l android/app/build/outputs/apk/debug/app-debug.apk

# The debug APK on a clean emulator in the lab's android-lab service, over a 600 ms / 1% loss link.
android-lab: android
	scripts/android-lab.sh

# Play bundle: android/app/build/outputs/bundle/release/app-release.aab. Signed with the upload key
# when SATMUX_UPLOAD_KEYSTORE (+ _STORE_PASSWORD, _KEY_ALIAS, _KEY_PASSWORD) is set, else unsigned.
android-release: android-image
	mkdir -p "$(CARGO_CACHE)" "$(GRADLE_CACHE)" "$(GO_CACHE)" && $(ANDROID_DOCKER) $(if $(SATMUX_UPLOAD_KEYSTORE),-v "$(SATMUX_UPLOAD_KEYSTORE)":/upload.jks:ro \
	  -e SATMUX_UPLOAD_KEYSTORE=/upload.jks -e SATMUX_UPLOAD_STORE_TYPE -e SATMUX_UPLOAD_STORE_PASSWORD -e SATMUX_UPLOAD_KEY_ALIAS -e SATMUX_UPLOAD_KEY_PASSWORD) $(ANDROID_IMAGE) \
	  sh -c '$(ANDROID_NATIVE) && $(GRADLE) bundleRelease'
	@ls -l android/app/build/outputs/bundle/release/app-release.aab

# Release APK for GitHub releases: android/app/build/outputs/apk/release/app-release.apk, signed the
# same way as android-release. scripts/android-signed.sh sets the key from ShipOps' secrets.
android-apk: android-image
	mkdir -p "$(CARGO_CACHE)" "$(GRADLE_CACHE)" "$(GO_CACHE)" && $(ANDROID_DOCKER) $(if $(SATMUX_UPLOAD_KEYSTORE),-v "$(SATMUX_UPLOAD_KEYSTORE)":/upload.jks:ro \
	  -e SATMUX_UPLOAD_KEYSTORE=/upload.jks -e SATMUX_UPLOAD_STORE_TYPE -e SATMUX_UPLOAD_STORE_PASSWORD -e SATMUX_UPLOAD_KEY_ALIAS -e SATMUX_UPLOAD_KEY_PASSWORD) $(ANDROID_IMAGE) \
	  sh -c '$(ANDROID_NATIVE) && $(GRADLE) assembleRelease'
	@ls -l android/app/build/outputs/apk/release/app-release*.apk

# The app against a throwaway relay on a lab emulator: connects, then DNS, packets and HTTPS
# through the tunnel (androidTest ConnectTest). Both APKs in one Gradle run, so they share the
# debug signature.
android-lab-connect: android-image rust-image
	$(RUST_RUN) sh -c 'cargo build -q --locked --release -p satmux-relay'
	$(ANDROID_RUN) sh -c '$(ANDROID_NATIVE) && $(GRADLE) assembleDebug assembleDebugAndroidTest'
	scripts/android-lab-connect.sh

# The JNI layer and the app's unit tests with the core built for this machine, then the core
# through JNI and through a descriptor against a real relay.
android-test: android-image
	$(ANDROID_RUN) sh -c 'scripts/build-awg-android.sh --host && cd rust \
	  && SATMUX_AWG_LIB=/repo/rust/target/awg/libsatmuxawg.so SATMUX_REQUIRE_AWG=1 cargo test -q --locked -p satmux-android \
	  && cargo build -q --locked --release -p satmux-android \
	  && cd .. && SATMUX_REQUIRE_CORE=1 $(GRADLE) testDebugUnitTest --rerun'
	mkdir -p .pytest-tmp
	TMPDIR=$(CURDIR)/.pytest-tmp python3 tests/probe_harness.py rust/target/release/satmux-android-probe --profile '{profile}' --relay '{relay}'
	TMPDIR=$(CURDIR)/.pytest-tmp python3 tests/probe_harness.py $(ANDROID_DOCKER) --network host \
	  -e SATMUX_REQUIRE_CORE=1 -e SATMUX_TEST_PROFILE='{profile}' -e SATMUX_TEST_RELAY='{relay}' $(ANDROID_IMAGE) \
	  $(GRADLE) testDebugUnitTest --tests app.satmux.CoreTest --rerun
