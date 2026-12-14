# Rust core

`satmux-core`: frames, the v4/v5 carrier handshake and `satmux://` profiles, byte for byte the
same as `satmux.py` (checked against `tests/vectors/v4.json`). It will carry the travel router
client first, then the relay, Windows, Android and the Apple apps.

`satmux-relay`: the relay, a drop-in for `satmux.py server` (same flags, wire protocol, keyring
pushes, stats file and pages, and VPNs on your servers: wireguard-go, amneziawg-go or openvpn,
keys in memory only). The relay suites run against it too (`make test-rust-relay`). The
legacy v3 carrier stays in `satmux.py`. It answers pairing requests from new servers like
`satmux.py` does; sending one (`--pair`) is a one-time step at install that `satmux.py pair` does
next to either relay (`deploy/ground-relay.sh install --pair`), so the Rust relay refuses `--pair`
with a pointer to it. On one machine against the Python relay: half the CPU per
GB, 9 MB of memory instead of 44, 2.5 Gbit/s with four downloads instead of 1.45. Relay VMs run it
when `/opt/satmux/satmux-relay` is installed (`deploy/relay-start`), else `satmux.py`.

`satmux-tunnel`: the app core. Carriers to one relay, packet mode and the local HTTPS proxy (Fast
Web), behind a C interface (`include/satmux_tunnel.h`) for the apps: Swift today
(`RustTunnelEngine` in SatmuxKit's `SatmuxRust`) and Kotlin on Android, Windows next. `satmux-tunnel-probe`
drives it through that interface against a real relay; `make swift-rust-test` does the same from
Swift on Linux. On the Mac, `scripts/build-rust-apple.sh` builds the iOS and macOS library
(`apple/SatmuxKit/Rust/SatmuxRustCore.xcframework`; `scripts/build-apple.sh --rust` builds it and
the apps). The apps and tunnel extensions always link `SatmuxRust`: without the xcframework it is an
empty module (`RustCore.isBuiltIn` false) and the apps build as before. With it, Advanced shows Rust
Engine (`rustCore` in the profile's options); the extension then runs `RustTunnelEngine` and its
proxy, and falls back to the Swift engine when the Rust core does not come up. Xcode reads the
package manifest once: after adding or removing the xcframework, reset package caches (or build with
`--rust`, which does).

`satmux-routerapi`: the travel router page's API, a drop-in for `routerapi.py` (same requests,
answers, cookies and uci, ubus and nft calls), so the page needs no Python. CGI, `serve` (the socket
nginx proxies to) and `sample` (cron). The speed test is still `routerapi.py speedtest`.
`tests/test_routerapi.py` runs against it too (`SATMUX_ROUTERAPI=<binary>`), and compares its
answers with Python's. About 1 MB on the router (`make rust-router` checks the size).
`satmux-android`: the app core for Android, through JNI: it reads and writes the VpnService TUN
descriptor itself. `satmux-android-probe` runs it against a relay with a socket pair standing in for
the TUN. See `android/README.md`.

`satmux-probe`: runs the core against a real `satmux.py` relay: TLS 1.3 with ChaCha20 only and
the relay certificate pinned, the handshake, stream mode on several carriers, and packet mode.

| | |
|---|---|
| `make rust-test` | unit tests, vectors, then the probe against a relay (v5 and v4) |
| `make rust-lint` | rustfmt and clippy |
| `make test-rust-relay` | the relay suites against the Rust relay, the router page API tests against the Rust API |
| `make rust-relay` | static relay for x86_64 Linux (`x86_64-unknown-linux-musl`) |
| `make swift-rust-test` | the app core from Swift (Linux), against a relay |
| `make rust-router` | static binaries for the GL-MG1300 (`mipsel-unknown-linux-musl`, soft-float), with the API's size check |

Everything runs in Docker (`rust/Dockerfile`) with the nightly pinned in `rust-toolchain.toml`:
the router's target is Rust's lowest support tier, so its standard library is built from source.

ChaCha20 only: the router has no AES hardware, and AES-GCM there runs at a tenth of ChaCha20's
speed (GL-MG1300, one thread: 16 against 126 Mbit/s).
