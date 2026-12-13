# satmux go

A self-hosted VPN for GEO in-flight Wi-Fi (Inmarsat GX, Viasat, Panasonic Ku, SITA). Devices keep
warm TLS carriers to a relay you run at home. Websites open as 0-RTT streams: the relay does DNS
and the TCP handshake on the ground. Other traffic uses the same carriers as IP packets. On-demand relays in
cloud regions shorten the path after the satellite, and AmneziaWG gives access to your home network
and a fallback for networks that block VPNs. Native apps for iOS, iPadOS and macOS (Network
Extension), a Python client for laptops, and an OpenWrt package for travel routers.

Forked from [Th0rgal/satmux](https://github.com/Th0rgal/satmux) (MIT). The relay and the laptop
client are one Python file with no dependencies.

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

## Screenshots

iPhone (light or dark, following your GitHub theme): main screen, Location, Statistics, first launch;
Profiles, Diagnostics, Connect Automatically, Wi-Fi login.

<p>
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/iphone-main-dark.png"><img src="docs/images/iphone-main-light.png" alt="Main screen" width="200"></picture> <picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/iphone-location-dark.png"><img src="docs/images/iphone-location-light.png" alt="Location with regions" width="200"></picture> <picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/iphone-statistics-dark.png"><img src="docs/images/iphone-statistics-light.png" alt="Statistics" width="200"></picture> <picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/iphone-welcome-dark.png"><img src="docs/images/iphone-welcome-light.png" alt="Welcome" width="200"></picture>
</p>
<p>
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/iphone-profiles-dark.png"><img src="docs/images/iphone-profiles-light.png" alt="Profiles" width="200"></picture> <picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/iphone-diagnostics-dark.png"><img src="docs/images/iphone-diagnostics-light.png" alt="Diagnostics" width="200"></picture> <picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/iphone-autoconnect-dark.png"><img src="docs/images/iphone-autoconnect-light.png" alt="Connect Automatically" width="200"></picture> <picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/iphone-login-dark.png"><img src="docs/images/iphone-login-light.png" alt="Wi-Fi Login Needed" width="200"></picture>
</p>

iPad (split view) and the Mac menu bar panel:

<p>
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/ipad-statistics-dark.png"><img src="docs/images/ipad-statistics-light.png" alt="iPad: Statistics in split view" width="560"></picture> <picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/mac-panel-dark.png"><img src="docs/images/mac-panel-light.png" alt="Mac menu bar panel" width="240"></picture>
</p>

## Why

Non-Starlink in-flight Wi-Fi fails on three things that have little to do with bandwidth:

1. **Round trips.** ~600 ms each. A new HTTPS request costs DNS + TCP + TLS + request: ~2.4 s to
   the first byte, repeated for every origin on a page.
2. **Loss.** Random cabin Wi-Fi loss caps Reno/CUBIC at ~0.3 Mbit/s per flow at 600 ms and 0.5 %.
3. **Middleboxes.** Transparent split-TCP proxies on `:443` that drop connections under load, and
   intercepted `:53`.

## How

```text
direct:   device ── cabin DNS + :443 proxy ══ 3-4 GEO round trips ══▶ ground ──▶ origin   (resets)
satmux:   device ══ 6-12 warm TLS carriers on :8444 ══▶ relay (BBR, IW64) ──2 ms──▶ origin
```

- **Carriers:** long-lived TCP + TLS 1.3 connections on 8444, then 993, then 443. The relay's
  self-signed certificate is pinned, and a PSK challenge bound to it authenticates both sides. Each
  device has its own key. Relays store HMAC-SHA256 derivations of it for their own name only.
- **Streams (0-RTT):** `FT_OPEN host:port` + the app's first bytes (the TLS ClientHello) in one
  write. The relay resolves and connects on the ground. First byte after ~1.2 s instead of ~2.4 s.
  TLS is end to end.
- **Packets:** `FT_IP` carries IP packets for other traffic (UDP, apps that bypass the proxy). Each
  flow is pinned to one carrier.
- **Relay tuning:** BBR + fq, initial window 64 segments, no slow start after idle, socket buffers
  left to autotuning.
- **Lab** (600 ms, 0.5 % loss, 5/2 Mbit, 6 parallel new connections): 2.90 s direct, 1.66 s with
  streams; `git clone` 20 MB 196 s → 49 s after the buffer fix.

Full detail: [docs/PERFORMANCE.md](docs/PERFORMANCE.md) (round-trip budget, BBR vs loss, TCP / UDP /
QUIC, measurements), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) (diagrams),
[docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md) (flags and operation), [docs/PROTOCOL.md](docs/PROTOCOL.md)
(wire format), [docs/SECURITY.md](docs/SECURITY.md) (threat model).

## Components

| Part | What it is | Where |
|---|---|---|
| Relay | `satmux.py server`: carriers, streams, packet tunnel (TUN + NAT), signed keyring updates, stats | a small VM at home (Debian 13), rebuilt from cloud-init, keys on a second disk |
| satmuxctl | key authority, dynamic DNS (Cloudflare), regions on Vultr, web page with Settings | Docker or Kubernetes on your network, behind your login proxy |
| Region relays | the same relay on Vultr VMs, started on request, stopped 15 min after the last device | near satellite Wi-Fi exits; started automatically |
| Apps | iOS / iPadOS / macOS Network Extension: carriers, Local HTTPS Proxy (streams), packet tunnel, AmneziaWG (amneziawg-go 2.0) | `apple/` |
| Laptop client | `satmux.py client`: SOCKS5 / HTTP CONNECT, ground fetch, several uplinks | any OS with Python 3.9+ |
| Router | OpenWrt package: transparent streams for every device, two-seat bonding, captive-portal login, Airplane Mode on the side switch | `router/` |

App features: Exit (Automatic, a region, one of your servers, or one of your VPNs), Your VPNs
(WireGuard and AmneziaWG next to satmux, routed by address, carried inside satmux when UDP is
blocked), Can't Connect (on networks that block satmux), Statistics (live and last hour). There are no accounts. Data is stored on your servers only
([docs/PRIVACY.md](docs/PRIVACY.md)).

## Get started

[docs/SETUP.md](docs/SETUP.md): Cloudflare zone and token, relay VM with port forwards, satmuxctl,
first device, app. Optional: Vultr key for regions, AmneziaWG server for the home network.

## Repository

```text
satmux.py             relay + laptop client (stdlib only)
satmuxctl.py/.html    key authority, DNS, regions, page
starlink.py           Starlink exit points from its geofeed (satmuxctl)
deploy/               relay install (ground-relay.sh, relay-vm.sh), satmuxctl Dockerfile
scripts/              relay-userdata.py (cloud-init), lab/ (GEO, SSH, bonding, router labs)
apple/                SatmuxKit (Swift), App (iOS/macOS), AmneziaWG (Go bridge)
router/               OpenWrt package
tests/                pytest suite, protocol vectors
```

## Credits

satmux go is a fork of [satmux](https://github.com/Th0rgal/satmux) by Thomas Marchand (Th0rgal),
MIT licensed. The relay, the carrier protocol and the measurements above are his work.
satmux go adds the iOS, iPadOS and macOS apps, the home relay with satmuxctl (keys, dynamic DNS,
regions on demand, the page), your WireGuard and AmneziaWG VPNs, protocol v4/v5
hardening, and the travel router.

## License

MIT ([LICENSE](LICENSE)). Original work © 2026 Thomas Marchand.
