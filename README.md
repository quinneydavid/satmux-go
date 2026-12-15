# satmux go

A self-hosted VPN for GEO in-flight Wi-Fi (Inmarsat GX, Viasat, Panasonic Ku, SITA). Devices keep
warm TLS carriers to a relay you run at home. Websites open as 0-RTT streams: the relay does DNS and
the TCP handshake on the ground. Other traffic uses the same carriers as IP packets. You can add
more relays (a server at a friend's house, a cloud VM), run your WireGuard and AmneziaWG VPNs on
them, and start relays in cloud regions on demand. Apps for iPhone, iPad, Mac, Android and Windows,
a control page, and an OpenWrt package for travel routers. No accounts; data stays on your servers.

Forked from [Th0rgal/satmux](https://github.com/Th0rgal/satmux) (MIT).

## Screenshots

The control page: Devices with their status, Your Servers with a new server waiting for approval,
VPNs on your servers, Add Device.

<p>
<img src="docs/images/control-devices.png" alt="Control page: Devices" width="440"> <img src="docs/images/control-servers.png" alt="Control page: Your Servers" width="440">
</p>
<p>
<img src="docs/images/control-vpns.png" alt="Control page: VPNs" width="440"> <img src="docs/images/control-add-device.png" alt="Control page: Add Device" width="440">
</p>

Android: first run, Home, Exit, Settings.

<p>
<img src="docs/images/android-welcome.png" alt="Android: first run" width="200"> <img src="docs/images/android-home.png" alt="Android: Home" width="200"> <img src="docs/images/android-exit.png" alt="Android: Exit" width="200"> <img src="docs/images/android-settings.png" alt="Android: Settings" width="200">
</p>

The travel router's page: Home, Second Network, Airplane Mode, Can't Connect.

<p>
<img src="docs/images/router-home.png" alt="Router: Home" width="200"> <img src="docs/images/router-second-network.png" alt="Router: Second Network" width="200"> <img src="docs/images/router-airplane.png" alt="Router: Airplane Mode" width="200"> <img src="docs/images/router-cant-connect.png" alt="Router: Can't Connect" width="200">
</p>

All screenshots use example data. iPhone, iPad and Mac screenshots of the 0.9 design are still to
come.

## Why

Non-Starlink in-flight Wi-Fi fails on three things that have little to do with bandwidth:

1. **Round trips.** ~600 ms each. A new HTTPS request costs DNS + TCP + TLS + request: ~2.4 s to
   the first byte, repeated for every origin on a page.
2. **Loss.** Random cabin Wi-Fi loss caps Reno/CUBIC at ~0.3 Mbit/s per flow at 600 ms and 0.5 %.
3. **Middleboxes.** Transparent split-TCP proxies on `:443` that drop connections under load, and
   intercepted `:53`.

Upstream's measurements over Inmarsat GX Ka-band (~620 ms RTT, SITA `AS206433`, Amsterdam ground station):

```text
  ORIGIN (6× PARALLEL)  RAW CABIN WI-FI (:443)    1-RTT BBR + ZLIB MUX    SPEEDUP
  GitHub Repo           ████████████    TIMEOUT  ███░░░░░░░░░    4.66s  FIXED ✓
  GitHub API            ████████████  TCP RESET  ██░░░░░░░░░░    2.66s  FIXED ✓
  Hacker News           ████████████    TIMEOUT  ██░░░░░░░░░░    2.28s  FIXED ✓
  MDN Docs              ████████░░░░     12.01s  ██░░░░░░░░░░    2.30s     5.2×
  Cloudflare            ██░░░░░░░░░░      2.97s  █░░░░░░░░░░░    1.40s     2.1×
  PyPI JSON API         █████░░░░░░░      7.09s  ██░░░░░░░░░░    2.64s     2.7×
  6-Origin Burst:    19.13s (3/6 failed)  →  5.35s (0/6 failed)   [3.6× faster · -76% TTFB]
```

## How it works

```text
direct:   device ── cabin DNS + :443 proxy ══ 3-4 GEO round trips ══▶ ground ──▶ origin   (resets)
satmux:   device ══ 6-12 warm TLS carriers on :8444 ══▶ relay (BBR, IW64) ──2 ms──▶ origin
```

- **Carriers:** long-lived TCP + TLS 1.3 connections on 8444, then 993, then 443. The relay's
  self-signed certificate is pinned, and a PSK challenge bound to it authenticates both sides. Each
  device has its own key. Each relay stores HMAC-SHA256 derivations of it for its own name only.
- **Streams (0-RTT):** `FT_OPEN host:port` + the app's first bytes (the TLS ClientHello) in one
  write. The relay resolves and connects on the ground. First byte after ~1.2 s instead of ~2.4 s.
  TLS is end to end.
- **Packets:** `FT_IP` carries IP packets for other traffic (UDP, apps that bypass the proxy). Each
  flow is pinned to one carrier.
- **Relay tuning:** BBR + fq, initial window 64 segments, no slow start after idle, socket buffers
  left to autotuning.
- **Lab** (600 ms, 0.5 % loss, 5/2 Mbit, 6 parallel new connections): 2.90 s direct, 1.66 s with
  streams; `git clone` 20 MB 196 s → 49 s after the buffer fix.

More: [PERFORMANCE](docs/PERFORMANCE.md) (round-trip budget, BBR vs loss, measurements),
[ARCHITECTURE](docs/ARCHITECTURE.md) (diagrams), [HOW-IT-WORKS](docs/HOW-IT-WORKS.md) (flags and
operation), [PROTOCOL](docs/PROTOCOL.md) (wire format), [SECURITY](docs/SECURITY.md) (threat model),
[PRIVACY](docs/PRIVACY.md).

## Features

### Apps

| | iPhone, iPad, Mac | Android | Windows |
|---|---|---|---|
| Engine | Network Extension (Swift; Rust engine optional) | Rust app core over VpnService | Rust app core on a Wintun adapter, tray menu |
| Exit: Automatic, Satmux regions, Your Servers, Your VPNs | yes | yes | yes |
| Allow Local Network Access | yes | yes | yes |
| Can't Connect | yes | yes | yes |
| VPNs on your servers | yes | yes (no DNS by domain yet) | yes |
| VPNs on the device (WireGuard, AmneziaWG) | yes | not yet | not yet |
| Fast Web (local HTTPS proxy, streams) | yes | not yet | not yet |
| Connect On Demand | yes | not yet | not yet |

- **Exit.** Automatic picks the fastest relay; one of your own servers wins when it is within 20 ms
  of the fastest region. Or pick a Satmux region, one of your servers, or a VPN that carries
  everything.
- **Can't Connect.** When the internet works but no relay answers on 8444, 993 or 443 and there is no
  login page, the tunnel holds all traffic and offers Try Again, Use Without Satmux, or (Apple) one of
  your VPNs.
- **Set up** by scanning the device's QR code or pasting its link from the control page.
- Windows is cross-built and unit-tested on Linux; it has not run on Windows yet
  ([docs/WINDOWS.md](docs/WINDOWS.md)). Android: [android/README.md](android/README.md).

A Python client for laptops (`satmux.py client`: SOCKS5 and HTTP CONNECT) needs no app.

### Control page (satmuxctl)

The key authority for your devices and servers, run on Docker or Kubernetes behind your login proxy.

- **Devices:** add one by type (iPhone or iPad, Android, Mac, Windows PC, Router), QR code or link,
  rename, remove. Status from every server's report ("Connected · Home", "Last seen 2 h ago").
- **Your Servers, VPNs, Regions** (below) and **Settings** (Cloudflare token and zone, Vultr key).
- **API Keys** for scripts and assistants: REST and an MCP server, each key limited to what it can
  change ([docs/API.md](docs/API.md)).
- Dynamic DNS on Cloudflare for the home relay and your servers; signed keyring pushes to every
  relay.

### Your Servers

Relays you run besides the home one, each with a name people see (`Parents’ House`) and a DNS name
(`parents-house.vpn.example.com`).

- **Add Server** makes a one-time code (4 characters, 15 minutes) and an install command for
  Debian or Ubuntu:

  ```bash
  curl -fsSL https://github.com/quinneydavid/satmux-go/releases/download/v0.9.0/relay.sh | sudo sh -s -- \
    --pair K7QM@vpn.example.com --relay-name parents-house.vpn.example.com --admin-key ...
  ```

  `relay.sh` downloads that release's relay bundle, checks its SHA-256 and installs it. The new
  server asks to join; the page shows it with **Approve** and **Decline**.
- Each server only holds key derivations for its own name, and its certificate is pinned on first
  contact.

### VPNs

- **On your servers:** import a WireGuard, AmneziaWG or OpenVPN profile on the control page, pick the
  server it **Runs On** and the devices that may use it. Keys stay in the server's memory only
  (wireguard-go, amneziawg-go or openvpn, under either relay). A VPN that reaches everything
  is an exit choice; any other reaches its ranges whenever it is on.
- **On the device (Apple apps):** WireGuard and AmneziaWG profiles next to satmux, several at once,
  routed by the most specific match. Their UDP rides inside the carriers where UDP is blocked.

### Regions

With a Vultr API key, relays start near where satellite Wi-Fi reaches the internet and stop 15
minutes after the last device disconnects.

### Travel router

An OpenWrt package (first target: GL.iNet Mango 2) that puts every device on its Wi-Fi or LAN port
through satmux, without the app ([router/README.md](router/README.md)).

- Transparent streams for all TCP; other UDP through the relay with the Rust client.
- Uplinks: plane, hotel or airport Wi-Fi, a USB-tethered phone ("Phone Backup"), USB Wi-Fi, WAN
  Ethernet.
- **Second Network:** its own Wi-Fi, password and exit (Home or one of your servers).
- **Airplane Mode** on the side switch: the router's own Wi-Fi networks stop; the uplink keeps working.
- **Login** for captive portals from the router page.
- **Can't Connect:** when the uplink works but no relay answers, web pages go to the router page:
  Try Again or Use Without Satmux. Nothing leaves unprotected until then.

## Quick start

[docs/SETUP.md](docs/SETUP.md): a Cloudflare zone and token, the home relay VM with three port
forwards, satmuxctl, the first device, the app. Then optionally a Vultr key for regions, more
servers (the install command above) and VPNs.

## Repository

```text
satmux.py             relay + laptop client (Python, stdlib only)
satmuxctl.py/.html    control page: keys, DNS, servers, VPNs, regions
starlink.py           Starlink exit points from its geofeed (satmuxctl)
rust/                 Rust workspace (below)
apple/                SatmuxKit (Swift), App (iOS, iPadOS, macOS), AmneziaWG (Go bridge)
android/              Kotlin and Jetpack Compose app
windows/              Windows manifest (the app is rust/satmux-windows)
router/               OpenWrt package and router page
deploy/               relay install (relay.sh, ground-relay.sh, relay-vm.sh), satmuxctl Dockerfile
scripts/              release and build scripts, cloud-init, labs
tests/                pytest suite, protocol vectors
docs/                 setup, architecture, protocol, security, privacy
```

Rust crates ([rust/README.md](rust/README.md)):

| Crate | What it is |
|---|---|
| `satmux-core` | frames, the carrier handshake and `satmux://` profiles, byte for byte the same as `satmux.py` |
| `satmux-tunnel` | the app core: carriers, packet mode, local HTTPS proxy, behind a C interface (Apple Rust engine, Android, Windows) |
| `satmux-android` | JNI layer over the app core |
| `satmux-windows` | the Windows tray app and `satmux-cli` |
| `satmux-relay` | static relay, a drop-in for `satmux.py server` (half the CPU per GB); no VPNs yet |
| `satmux-client` | the travel router's client: transparent TCP, SOCKS5, HTTP proxy, UDP on a TUN device |
| `satmux-routerapi` | the router page's API, a drop-in for `routerapi.py` |
| `satmux-probe` | runs the core against a real relay |

## Credits

satmux go is a fork of [satmux](https://github.com/Th0rgal/satmux) by Thomas Marchand (Th0rgal),
MIT licensed. The relay, the carrier protocol and the measurements above are his work.
satmux go adds the apps, the control page (keys, dynamic DNS, your servers, VPNs, regions), the Rust
core and relay, protocol v4/v5 hardening, and the travel router.

## License

MIT ([LICENSE](LICENSE)). Original work © 2026 Thomas Marchand.
