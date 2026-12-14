# Windows

`satmux.exe` is a tray app: the app core (`satmux-tunnel`, packet mode, the same code as the iPhone,
Mac and Android apps) on a [Wintun](https://www.wintun.net) network adapter. Everything goes through
the adapter except the relay's own addresses and the local network.

## Build

    make windows        # dist/satmux-windows-<version>.zip

The build runs in the project's Rust image (`rust/Dockerfile`): the `x86_64-pc-windows-gnu` target
with mingw-w64 as linker. It downloads `wintun-0.14.1.zip` once (to `~/.cache/satmux-windows`) and
checks it against its published SHA-256 before packing `wintun.dll`. CI builds the same zip on every
PR (the `windows` job) and keeps it as an artifact.

The zip holds:

| File | |
|---|---|
| `satmux.exe` | the tray app |
| `satmux-cli.exe` | the same tunnel from a command prompt: `--version`, `check <link>`, `connect <link>` |
| `wintun.dll` | Wintun 0.14.1 (amd64) |
| `satmux.exe.manifest` | asks for administrator rights (Wintun and the routes need them) |
| `LICENSE.txt`, `WINTUN-LICENSE.txt`, `BORINGTUN-LICENSE.txt` | licences |

## Install

Unzip anywhere (for example `C:\Program Files\Satmux`), keep the files together, and open
`satmux.exe`; Windows asks for administrator rights.

## The tray menu

The same design as the iPhone and Mac apps, in a menu (`src/menu.rs` builds it each time it opens):

- **Connected · Automatic · Singapore (Satmux)**: the status and the exit (also the icon's tooltip)
- **Connect** / **Disconnect**
- **Exit ▸** Automatic (and what it picks); **Satmux**: the regions (`relay=`), fastest first, with
  their latency and the fastest marked; **Your Servers**: Home and your other servers (`srv=`);
  **Your VPNs**: VPNs that carry everything (on this PC, or run by your servers)
- **VPNs ▸** each VPN with a check and its state (On, Off, Connected, Connecting…, Not Reachable;
  Unavailable for a server that doesn't run VPNs): first those on this PC, then server VPNs
  (`vpn=`); **Add VPN…** opens a `.conf` file
- **Allow Local Network Access** (off by default)
- **Paste Link**: a `satmux://` link from the clipboard
- **Diagnostics…**: the state, the relays and their latency, recent events, in Notepad
- **Quit Satmux**

Automatic is the fastest relay; one of your own servers wins when it is within 20 ms of the fastest
region (a region that is off counts a minute to start). Latency is a TCP connect, measured every
minute; while connected the relays' addresses stay outside the tunnel, so it stays direct.

Kept in `%APPDATA%\Satmux`: `link`, `settings.json` (exit, Allow Local Network Access, server VPNs
turned off, VPNs added) and `vpns\<id>.conf.dpapi` (each added VPN's config, encrypted for the
Windows user with DPAPI).

### Server VPNs

As in the other apps (docs/PROTOCOL.md 3.5): through the gateway of the server the tunnel runs
through (`stats_url`, port 8445), `GET /vpn.json` every 30 s and `POST /vpn/select`
`{"exit": id or null, "on": [ids]}` on every new session (another relay, address or reconnect). 404
means the server doesn't run VPNs: they show as Unavailable. Choosing a server VPN as the exit
connects through that server. A chosen VPN's `domains` go to its `dns` through Windows' Name
Resolution Policy (rules with the comment `Satmux`, removed on Disconnect); with a VPN as the exit,
its `dns` becomes the adapter's DNS.

### Can't Connect

When no relay answers on any of its ports, the app asks Windows' own check
(`www.msftconnecttest.com/connecttest.txt`). A login page: "Sign in to this network first." Nothing:
"No internet connection." The internet works: this network blocks Satmux. The adapter then takes all
traffic and drops it, a notification says "Can't connect on this network." and a dialog asks:

- **Use <VPN>** (each VPN on this PC that carries everything)
- **Try Again**
- **Use Without Satmux** ("Traffic won't be protected.")

The relays are tried again every 20 s; when one answers, the dialog closes and Satmux connects.

Use <VPN> runs that VPN alone, with no Satmux connection: the adapter takes the VPN's address
(`Address`), DNS and MTU, the VPN's server keeps the original route, and the held traffic goes
through the VPN. Its server's address is looked up when Connect starts, since names may not
resolve once traffic is held. It runs until Disconnect or another network (the default route is
checked every 20 s); then Satmux connects again.

### VPNs on this PC

Add VPN… reads a WireGuard or AmneziaWG `.conf`: the name comes from the file name, what it
reaches from AllowedIPs. One that reaches part of the internet is on at once and shows under
VPNs ▸ with a check; one that carries everything (`0.0.0.0/0`) is an exit, chosen under Exit ▸
Your VPNs and offered at Can't Connect.

They run in the app itself, on the Satmux adapter's packets (`src/device_vpns.rs`, the same rules
as the iPhone and Mac apps), with [BoringTun](https://github.com/cloudflare/boringtun)'s WireGuard
(BSD-3-Clause; its protocol core only, no driver):

- **Routing**: a destination goes to the VPN whose AllowedIPs match it most specifically; the exit
  VPN takes everything else, except the Satmux tunnel's own subnet (its gateway, page and DNS).
  Two VPNs with the same range: the first in the list keeps it, and turning on the second says
  "Office and Lab both use 198.51.100.0/24." Each VPN's ranges also get a route into the adapter,
  so they win over a local network route that is less specific.
- **Addresses**: packets leave with the VPN's own `Address` (the server accepts nothing else) and
  replies come back to the Satmux address Windows knows; IPv4 and TCP/UDP checksums are adjusted.
- **Its UDP**: straight to the VPN's server, whose address keeps the original route (like the
  relays'). When no handshake gets through within 10 s (UDP blocked, typically on a plane), the
  VPN moves inside Satmux: its datagrams go up as UDP packets from the tunnel address and the
  relay sends them on; the answers are taken out before they reach Windows. A new connect starts
  direct again.
- **AmneziaWG**: the same WireGuard with AmneziaWG's obfuscation around each message: `Jc` junk
  packets of `Jmin`..`Jmax` bytes before each handshake, `I1`..`I5` signature packets before them
  (`<b 0x..>`, `<r n>`, `<rc n>`, `<rd n>`, `<c>`, `<t>`), `S1`..`S4` random bytes in front of
  the initiation, response, cookie reply and data, and `H1`..`H4` as the message types (a range
  picks a new value per message).
- **DNS**: an exit VPN's `DNS` servers become the adapter's (a server VPN chosen as the exit wins
  over it). A split VPN whose `DNS` line also names domains (wg-quick's search domains, for
  example `DNS = 198.51.100.53, corp.example.com`) gets Name Resolution Policy rules: those
  domains go to its servers, like a server VPN's.
- **MTU**: while VPNs run, the adapter's MTU is 80 below the relay's (room for WireGuard when a
  VPN rides inside Satmux), and no more than a VPN's own `MTU`.
- The menu shows each VPN's state: Connected (a handshake in the last 200 s), Connecting… (the
  first 30 s) or Not Reachable. Diagnostics lists each one with its path (directly or inside
  Satmux).

Only the first `[Peer]` and IPv4 run; an IPv6-only server can't be used.
`menu::DEVICE_VPNS_SUPPORTED` set to false greys them out as "Not Available".

## How it routes

When the relay sends the tunnel settings:

- the adapter gets the address, MTU and DNS servers from the relay
- every relay's IPv4 addresses get a host route through the original default gateway, so the
  carriers never loop into the adapter (Windows has no per-app exclusion like Android's)
- `0.0.0.0/1` and `128.0.0.0/1` go to the adapter: more specific than the default route, less
  specific than the local network's own subnets
- Allow Local Network Access off: each local subnet goes to the adapter as two halves (more specific
  than its on-link route); the gateway keeps an on-link host route so the relays stay reachable. On:
  the local subnets stay direct
- IPv6 (`::/1`, `8000::/1`) goes to the adapter too so it cannot leak; the relay is IPv4 only and
  the core answers IPv6 connects with a reset

Disconnect removes the relay and gateway routes; the adapter's own routes leave with the adapter.

## State

Cross-built and unit-tested on Linux (`cargo test -p satmux-windows`: the menu, exits, server VPNs,
routes, settings, HTTP, and the VPNs on this PC: routing, configs, AmneziaWG, checksums, and a
WireGuard and an AmneziaWG handshake with a packet round trip against a server on the loopback,
directly and inside Satmux). **It has not run on Windows yet**: the first run needs a Windows 10/11
PC or VM (x64). To check there first: the tray icon and menu (radio and check marks, right-aligned
latency), the notification, the Can't Connect dialog, Add VPN…, Allow Local Network Access off
(the on-link gateway route), the Name Resolution Policy rules, and for VPNs on this PC: a split
VPN and an exit VPN against real WireGuard and AmneziaWG servers, the server's host route, the
move inside Satmux with UDP blocked (a firewall rule), Use <VPN> at Can't Connect, the MTU, and
Windows Firewall staying quiet about the UDP sockets.

Not yet: code signing (planned: Azure Trusted Signing, so SmartScreen stays
quiet), an installer, start at login, the app's real icon, reconnect after sleep or a network
change, and ARM64.
