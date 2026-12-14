# How satmux go works

The protocol, the relay, the clients and satmuxctl in detail. For a first install, follow
[SETUP.md](SETUP.md); for diagrams of the parts and the traffic, [ARCHITECTURE.md](ARCHITECTURE.md).

## Why

Non-Starlink inflight Wi-Fi breaks on three things that have little to do with bandwidth:

1. **Cabin `:443` middleboxes and DNS interception.** A transparent split-TCP proxy on `:443` drops
   connections under load; `:53` is intercepted. Other TCP ports pass untouched.
2. **Round trips.** Every new connection pays DNS + TCP + TLS at ~620 ms each.
3. **Loss.** Cabin Wi-Fi loss makes CUBIC halve its window again and again.

## How

```text
direct:   device ── cabin DNS + :443 proxy ══ 3-4 GEO round trips ══▶ ground ──▶ origin   (resets)
satmux:   device ══ 6-12 warm TLS carriers on :8444 ══▶ ground relay (BBR) ──2 ms──▶ origin
```

* **Carriers**: long-lived TCP+TLS 1.3 connections to the relay, opened before you need them.
  The relay's self-signed certificate is pinned; a PSK challenge bound to that certificate proves
  both sides ([protocol](PROTOCOL.md)).
* **Laptop (stream mode)**: local SOCKS5 `:1080` and HTTP CONNECT `:8080` answer instantly and send
  the open + your TLS ClientHello in one burst (saves a round trip; TLS stays end to end). The
  `:8081` gate fetches whole pages on the ground in one round trip. `gh` and `git` are routed too.
* **iPhone, iPad, Mac (packet mode)**: a Network Extension VPN sends IP packets over the carriers;
  the relay forwards them with NAT. Every app is covered, DNS resolves on the ground, TLS stays end
  to end.

## Running the pieces by hand

### 1. Ground relay

Rent a small Linux VM (Debian/Ubuntu, any size) close to where your flight's satellite traffic
lands; after a flight, the stats page tells you where that was and what a better-placed relay would save. Check `curl ipinfo.io` on cabin Wi-Fi first: Emirates / Middle East / Europe (Inmarsat GX,
SITA `AS206433`) land in the Netherlands → Amsterdam or Frankfurt; North America → `us-east` /
`us-west`; Asia-Pacific → Singapore or Tokyo. Open TCP `8444` in the provider firewall.

**Fallback ports: 993, then 443.** Forward public TCP 8444, 993 and 443 to the relay's 8444 and
give devices a profile with all three: `sudo /opt/satmux/ground-relay.sh profile <name> --host
<public name> --public-port 8444 --alt-port 993 --alt-port 443` (same key and pin; `install` and
`add-key` take the same options). satmuxctl's profiles use this order.

- **8444 first.** A cabin's 443 proxy accepts the connection and drops it later under load, and a
  client only moves to the next port when one does not connect at all.
- **993 next** (mail over TLS). Business Wi-Fi tiers keep it open, it is TLS from the first byte like
  a carrier, and cabin web proxies leave it alone.
- **443 last,** for networks that allow nothing else (some hotels and offices).

Once every device runs
an app build with the v5 handshake, add `--no-v4` to `SATMUX_ARGS` in `/etc/default/satmux` and
restart: anyone without a key then sees an ordinary web server answering 404 (SECURITY.md).

From your laptop:

```bash
git clone <this repo> && cd satmux
deploy/ground-relay.sh remote root@203.0.113.7 --name laptop
```

This installs `/opt/satmux`, a hardened systemd service with packet mode on, BBR, a relay
certificate and a key, and prints the client profile:

```
satmux://<psk>@203.0.113.7:8444?pin=<cert sha256>&name=laptop
```

The profile is a secret: anyone holding it can use the relay. Make one per device:

```bash
deploy/ground-relay.sh remote root@203.0.113.7 --name phone       # adds the key, keeps the others
ssh root@203.0.113.7 /opt/satmux/ground-relay.sh revoke-key phone   # lost phone
```

Other options: run `sudo deploy/ground-relay.sh install` on the VM itself, or the container:

```bash
docker build -t satmux .
docker run -d --name satmux --network host --cap-add NET_ADMIN --device /dev/net/tun \
  -v satmux:/data satmux server --tun
docker run --rm -v satmux:/data satmux keygen --state-dir /data --name laptop --host 203.0.113.7
docker kill -s HUP satmux     # load the new key
```

Rotation and revocation on the VM: `/opt/satmux/ground-relay.sh add-key <name>` / `revoke-key <name>`
(the relay reloads on `SIGHUP`; carriers of a revoked key are closed). Health: `curl 127.0.0.1:8445/healthz` and `/metrics`
on the VM.

Pause UDP VPNs (Tailscale/WireGuard) inflight: blocked UDP retries compete for cabin airtime.

### Stats page

The relay keeps 24 hours of efficiency numbers and serves them as a page. It starts with **where
your traffic lands**: the city, country and network where the plane's traffic reaches the internet,
where the relay is, and how many milliseconds every round trip spends between the two, with a
verdict ("a relay near Amsterdam would save ~150 ms per round trip"). Then: bytes saved by
compression, the measured satellite round trip, estimated round trips (and waiting time) saved by
0-RTT opens and ground fetches, ground connect times, VPN traffic and drops, per device and per
carrier. No port forwarding needed; open it through satmux itself:

* **iPhone / iPad / Mac app:** Diagnostics → Statistics while connected (on the Mac, Settings →
  Statistics): latency, throughput, compression, round trips saved, carriers, session and server
  numbers. The full page is on port 8445 of the tunnel gateway, through the tunnel.
* **Laptop client:** `http://stats.satmux/` in a browser using the satmux proxy (`bin/satmux-macos on`),
  or `curl -x http://127.0.0.1:8080 http://stats.satmux/stats.json`.
* **On the VM:** `curl 127.0.0.1:8445/stats.json`, or `ssh -L 8445:127.0.0.1:8445 root@<vm>` and open
  `http://localhost:8445/`.

### 2. iPhone / iPad / Mac app

Install from TestFlight, then open the `satmux://` profile (tap the link, scan it as a QR code with
the Camera app, or paste it) and press **Connect**. On the Mac the app lives in the menu bar.

### 3. Laptop client (Python, any OS)

```bash
python3 satmux.py client --profile 'satmux://…' &      # SOCKS5 :1080, HTTP :8080, gate :8081
./bin/satmux-macos on 203.0.113.7                      # macOS: system proxy, git, gh, launchd env
./bin/satmux-bench                                     # raw cabin Wi-Fi vs satmux
./bin/satmux-get https://example.com/archive.tar.gz    # parallel range download over the gate
./bin/satmux-macos off                                 # after landing
```

An old upstream client (v3) can still connect if you start the relay with `--legacy-port 8443`
and run the client with `--legacy`; its frames are not encrypted ([why that matters](SECURITY.md)).

### Several relays (home + per region)

A profile can list more relays: `keygen --host relay.example.com --relay nl.relay.example.com:8444~<pin>`.
The apps and the laptop client measure every relay at connect and use the fastest that answers.
They re-check only on reconnect, after 90 s without carriers, or every half hour, and switch only
when another relay is clearly faster. Names that don't resolve are skipped, so a cloud relay that
is switched off drops out. Each relay has its own key, derived from the device key
([why](SECURITY.md#per-relay-keys-several-relays)). `satmux.py derive-keyring --relay-name
nl.relay.example.com` prints the keyring for another relay.

**When the exit moves** (on Starlink, a new point of presence, 2 to 5 times per flight), the apps
re-check at once. The relay reports the device's public address in each `TUN_CONFIG` (`exit`);
the apps treat a new /24 that holds for a minute as a move, at most one every 5 minutes
(`ExitWatch`). If another relay is clearly faster, new connections go to it and connections
already open finish on the relay they started on (`FlowSplitter`): the system keeps its tunnel
address, packets are rewritten to each relay's address, and the old relay is let go once it
carries nothing (TCP: after FIN or RST, or 10 minutes idle; other traffic: 1 minute idle).

### 4. Relay at home: dynamic DNS (satmuxctl)

A relay behind a home connection needs a name that follows the home IP. `satmuxctl.py ddns` keeps
one DNS-only A record (e.g. `relay.example.com`) on the connection's public IPv4, checked every five
minutes against two Cloudflare trace endpoints that must agree. It runs anywhere on the same
connection *except the relay itself*: the relay holds only relay keys, never a DNS token.

```bash
CF_API_TOKEN=… SATMUX_DNS_ZONE=example.com SATMUX_DNS_NAME=relay.example.com \
  python3 satmuxctl.py ddns            # /healthz and /status on :8080; --once for a single check
docker build -f deploy/satmuxctl.Dockerfile -t satmuxctl .   # unprivileged, read-only root works
```

Give the token **Zone / DNS / Edit on that one zone only**. Do not add client IP filtering for the
home address: when that address changes the token stops working, which is exactly when satmuxctl
needs it. satmuxctl itself refuses to touch anything except the base name and names under it
(`sg1.relay.example.com` for cloud relays), never proxies a record, and never logs the token. A
hijacked record can only cause an outage: the apps check the relay's certificate pin.

Run the relay on its own small VM in a DMZ: nothing else on it, no credentials, outbound to the
internet only (no LAN), inbound only the carrier port.
#### Keys managed by satmuxctl (key authority)

With `SATMUX_DATA` set, satmuxctl holds the device keys, its push signing key (Ed25519), the region
certificates and the page's settings in that directory (mode 700), and serves the Satmux page.
Behind your login proxy it lists devices (QR code, exit: Automatic or Home),
regions (start / stop), and Settings (Cloudflare, home relay, Vultr, limits).

- **The home relay** is built with `relay-userdata --admin-pubkey <satmuxctl's public key>
  --admin-from <the network satmuxctl connects from>`. satmuxctl pushes it a signed keyring of keys
  derived for its name, over the relay's own port, every 15 seconds (`SATMUX_PUSH_INTERVAL`).
  A rebuilt relay is current within seconds.
- **Checks on a push:** the relay accepts it only from that network, with that signature, naming
  itself, fresh, and with a newer serial. Anyone else gets the same nginx 404 as before. The
  relay's certificate is pinned on first contact, and satmuxctl refuses to push if it changes.
  An accepted push is answered with where the relay's clients reached the internet in the last
  hour (city, country, network; no addresses), which drives the automatic regions below.
- **Profiles** list the home relay and the recommended regions, each with its pin.
  Region bundles are made on demand when a region starts.
- **The regions document** rides along with each push, signed on its own: the regions, their
  state (on, starting, off), address and pin, and each device's exit (Automatic or Home). Devices read
  it through the tunnel. They cannot start or choose a region; a device may turn one off.
- **The page** requires the header your login proxy sets (`Remote-User`; strip it from clients at
  the proxy). Changes also need an `X-Satmux` header, and the page runs under a strict CSP.

#### Cloud relays per region (satmuxctl relay up)

For flights whose satellite traffic lands far from home, satmuxctl starts a relay VM in the
matching region and gives it the name `<region>.<base>` (e.g. `nl.relay.example.com`):

```bash
satmuxctl relay up nl --hours 14     # before the flight; the reaper destroys it after 14 h
satmuxctl relay list
satmuxctl relay down nl
```

- **The VM:** each one is a fresh Debian VM on Vultr (about $5 a month, billed by the hour). Its
  cloud-init carries the release and that region's bundle. It has a provider firewall (inbound TCP
  8444, 993 and 443 only; 993 and 443 are forwarded to the relay on 8444) plus the same nftables host firewall as the home relay, and SSH is off.
- **Limits:** at most `SATMUX_MAX_RELAYS` (default 2) run at once, and each gets at most
  `SATMUX_MAX_HOURS` (default 48). Running `up` again extends the expiry.
- **The bundle:** `satmux.py region-bundle --relay-name nl.relay.example.com`, run where the device
  keys are, prints the region's long-lived certificate and its derived keyring as JSON. satmuxctl
  reads it from `SATMUX_BUNDLE_NL`. The certificate is made once, so the region's pin in your
  profiles never changes, whichever VM answers.
- **Profiles:** add each region once with `--relay nl.relay.example.com:8444~<pin from the bundle>`.
  While a region is off its name doesn't resolve, and the apps skip it.

#### Regions

Devices don't pick a region: satmux speeds up slow links, it doesn't change your country. The
regions are `SATMUX_REGIONS` (default near where satellite Wi-Fi reaches the internet). One starts by
itself (below) or from the page and turns off `SATMUX_IDLE_MINUTES` (default 15) after its last
device leaves. satmuxctl reads Vultr's list of locations daily (`vultr-regions.json` in the data
directory caches it).

A region relay that stops answering keyring pushes for 3 minutes (or a new one that never answers
within 10) is replaced: satmuxctl destroys the VM and starts a new one with the same name and pin.
After 3 replacements in an hour it stops trying, logs an error and the page shows the region as Not
Responding; the idle stop still turns it off.

#### Regions that start by themselves (SATMUX_AUTO_REGIONS=on)

On a flight, traffic reaches the internet at the satellite operator's ground station, which can
be a continent away from home. With every push the home relay tells satmuxctl where its clients
exit. When an exit point seen in the last 15 minutes is at least `SATMUX_AUTO_SAVING_KM` (default
2000) closer to an offered region than to home, satmuxctl starts that region for
`SATMUX_AUTO_HOURS` (default 3) and extends it while the exit point stays active. The apps re-check
every 30 minutes, which keeps that exit point visible at home, and they move to the region once it
is clearly faster. Like every region, it turns off 15 minutes after its last device leaves
(`SATMUX_IDLE_MINUTES`), and it is not started again right away for the same exit.

- Exit points near home start nothing.
- The relay limits above apply. The page shows each automatic start and why it happened.
- Home's location comes from the relay's own lookup, or from `SATMUX_HOME_LOC=lat,lon`.

#### Starlink: following the exit point

On a Starlink flight the plane reaches the internet at a Starlink point of presence (PoP), and the
PoP changes 2 to 5 times per flight. Each PoP hands out addresses from its own ranges, which
Starlink publishes with their city ([geofeed](https://geoip.starlinkisp.net/feed.csv), RFC 8805:
`prefix,country,region,city,postal`).

- **Relay:** each exit in the push answer carries its network (`/24`, or `/48` for IPv6), never
  the address. Each `TUN_CONFIG` carries the client's own public address (`exit`).
- **satmuxctl** (`starlink.py`) reads the geofeed at start and daily (`starlink-geofeed.csv` in
  the data directory caches it; `SATMUX_STARLINK_FEED=''` turns it off). An exit in Starlink's
  ranges is placed at its PoP city, which beats the IP-location guess. When the newest exit is at
  a new PoP, the log says so ("Starlink moved from London, GB to Frankfurt, DE") and
  the region nearest the new PoP starts, with the usual 2000 km rule: no region where home is
  about as close. The region of the PoP left behind ends 15 minutes after its last device leaves.

#### Measuring on an emulated satellite link

`scripts/lab/geo-lab.sh` runs a relay, a client and an HTTPS origin in containers with a GEO link
(`--rtt 600 --loss 0.5 --down 5mbit --up 2mbit`) or a Starlink-like one (`--rtt 50 --loss 0.2
--down 100mbit --up 20mbit`). It reports when TLS is ready and when the page is done for direct,
packet mode (the apps today) and stream mode. Add `--tuned` for the relay's satellite settings.
One run at the GEO defaults with `--tuned`, 6 parallel new connections:

| | TLS ready | page done |
|---|---|---|
| direct | 1.25 s | 2.90 s |
| packet mode | 1.27 s | 2.97 s |
| stream mode | 0.65 s | 1.66 s |

#### Relay VM: rebuilt, never patched

Each relay version is a fresh VM. Boot a plain Debian 13 "genericcloud" image (1 vCPU, 512 MB to 1 GB of
memory, 4 to 8 GB of disk) with a cloud-init file that carries the code. Give it a second small disk
(64 MB is plenty) for the keys:

```bash
make relay-userdata REF=v0.3.1 ARGS="--host relay.example.com --alt-port 8444 --keys phone,laptop \
  --state-disk /dev/sdb --dns 192.0.2.53 --ntp 192.0.2.123" > user-data.yaml
```

- **The VM never downloads code:** it needs no repository credentials and no extra network access.
  The release is checked against its SHA-256 before anything runs.
- **First boot runs `deploy/relay-vm.sh`.** It mounts the key disk, formatting it only when it is
  completely blank, then installs the relay. It also adds an nftables host firewall: inbound 8444 only;
  outbound and tunnel traffic go to the internet only, never a private range. Finally it
  turns on unattended upgrades and switches SSH off.
- **Upgrading is a new VM** built from a newer file with the same key disk attached. Keys and the
  certificate pin stay the same, so devices just reconnect.
- **Profiles are not printed during boot,** because the console log may be readable by others. Read
  them on the VM's console with `sudo /opt/satmux/show-profiles`.
- **Extra server flags** go in `--relay-args=--no-v4`.

#### VPNs on your servers

A VPN (page › VPNs) is a WireGuard or AmneziaWG profile that runs on one of your servers. satmuxctl
parses the `.conf` (Interface: PrivateKey, Address, DNS, MTU, Jc/Jmin/Jmax/S1/S2/H1–H4; Peer:
PublicKey, PresharedKey, Endpoint, AllowedIPs, PersistentKeepalive; PostUp and the like are ignored)
and sends it with every push to that server only. The relay starts `wireguard-go -f smxv<id>` (or
`amneziawg-go`), configures it over `/run/wireguard/smxv<id>.sock`, puts the profile's address on the
interface and keeps the key in memory. Flags: `--vpn-wireguard-go PATH`, `--vpn-amneziawg-go PATH`,
`--vpn-openvpn PATH`; `--vpn-backend test` pretends (tests).

An OpenVPN profile (`.ovpn`) is cleaned on the page to a fixed list of options, certificates inline.
The relay runs `openvpn --config /dev/fd/N --dev smxv<id> --dev-type tun --persist-tun
--route-noexec --script-security 1` with a management socket: it answers the username and password
prompt, follows the state and byte counts, and takes the routes, DNS and domains the server pushed
from `>UPDOWN:UP` (redirect-gateway from the logged push). openvpn sets its interface's address and
MTU; routes to it go in once the interface is there, and the pushed ranges become the VPN's reaches.
OpenVPN never runs in the apps (its libraries are GPL / AGPL).

A VPN with `0.0.0.0/0` is an exit: a device that chooses it sends everything through it. Any other
VPN reaches its ranges whenever the device turns it on. For each device address with a choice, the
relay fills table `1000000 + host number` with the VPN routes (`dev smxv<id>`, `blackhole` while that
VPN is down, `throw` for the tunnel network) and adds `ip rule from <address> lookup <table>
priority 5200`. Both relays also put a `blackhole` route with metric 4096 under each VPN route,
so a VPN whose process ends drops its packets until it runs again. The relay's NAT rule
(`-s <tun net> ! -o satmux0 -j MASQUERADE`) puts the VPN's address on the packets. Wire format and the device API: [PROTOCOL.md](PROTOCOL.md) 3.5.

## Build the apps

The Xcode project is generated from `apple/App/project.yml` (XcodeGen); the shared Swift core is
the `apple/SatmuxKit` package. On the Mac (Xcode 16+):

```bash
scripts/build-apple.sh --check            # SatmuxKit tests + unsigned build of both apps
export SATMUX_TEAM_ID=ABCDE12345 SATMUX_BUNDLE_ID=com.yourname.satmux
export ASC_KEY_ID=… ASC_ISSUER_ID=… ASC_KEY_PATH=~/keys/AuthKey_….p8
scripts/build-apple.sh --upload           # archive iOS + macOS, upload to TestFlight
```

One-time setup in the Apple developer account:

1. Register the App IDs `com.yourname.satmux` and `com.yourname.satmux.tunnel` with the
   **Network Extensions** and **Keychain Sharing** capabilities (automatic signing with
   `-allowProvisioningUpdates` creates the profiles).
2. Create the app in App Store Connect with that bundle id, for iOS and macOS (one record).
3. Create an App Store Connect team API key with the *Admin* role for the build host (only Admin keys
   get cloud-managed distribution certificate access; a key's access cannot be changed later).
4. The Info.plists declare `ITSAppUsesNonExemptEncryption = NO` because the apps only use the
   operating system's TLS and CryptoKit. Confirm that this matches your export-compliance answer.

Settings live in `apple/App/Config/Base.xcconfig`; put your own in `apple/App/Config/Local.xcconfig`
(git-ignored) to build from Xcode directly: `cd apple/App && xcodegen generate && open Satmux.xcodeproj`.

## Development

```bash
make test               # Python: protocol conformance against a real relay, client end to end
make lint
make test-root          # packet mode through a real kernel TUN + NAT (sudo)
make swift-test         # SatmuxKit build + tests in Docker (Linux)
make swift-lint
make swift-probe-test   # the Swift tunnel engine against a real relay
make vectors            # regenerate tests/vectors/v4.json after a deliberate protocol change
```

* [PROTOCOL.md](PROTOCOL.md): the wire protocol, for building other clients.
* [SECURITY.md](SECURITY.md): audit of the upstream protocol and the v4 hardening.

## Limits

* **Latency floor (~580–650 ms):** satmux removes round trips, not the distance to geostationary orbit.
* **Per-seat shaper (~4–5 Mbps typical):** compressible traffic beats it in stream/fetch mode
  thanks to zlib; packet mode and already-compressed data stay at the seat cap.
* **Packet mode tunnels TCP over TCP.** The relay drops packets instead of queueing them when a
  carrier backs up, so the device's TCP still sees congestion; stream mode on a laptop avoids
  the double TCP entirely.
* **Uses your paid cabin session;** it does not bypass captive portals.

