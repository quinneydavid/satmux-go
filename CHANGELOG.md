# Changelog

## Unreleased

## 0.7.0 (2026-12-04)

- **Apps, Connect Automatically:** on-demand rules connect on mobile data and Wi-Fi, except on the
  Wi-Fi networks listed (by name). Disconnecting by hand pauses it until the next Connect.
- **Apps, Wi-Fi login pages:** when carriers don't come up, the app checks Apple's captive-portal
  page (from the tunnel extension, or directly while the tunnel isn't up) and shows "Wi-Fi Login
  Needed" with Open Login Page; it pauses Satmux for the sign-in and reconnects when the app is
  opened again.
- **Apps, Shortcuts and Siri:** Connect Satmux, Disconnect Satmux, Set Satmux Location (App Intents).
- **Apps, notifications:** "Tokyo is ready" (or didn't start) when a region started from the app
  comes up while the app is in the background.
- **Mac:** the menu bar shows where the Mac is connected ("Home", the region); Connect
  Automatically and its networks are in Settings, General.

- **Docs for the public repo:** README rewritten as the satmux go front page (credits upstream),
  `docs/SETUP.md` (domain, relay VM, satmuxctl, devices, regions, home network), `docs/PRIVACY.md`,
  and the technical detail moved to `docs/HOW-IT-WORKS.md`.
- **Apps: regions without connecting to Home first.** The region list is remembered, so Location
  shows regions while disconnected and one can be picked before connecting. Connect then goes
  straight to it when it is on; when it is off, the app starts it through Home and switches when it
  is ready. A chosen region that was turned off while unused is started again the same way.

- **Apps:** choosing a region that is off asks first ("Start Mumbai? It takes about 2 minutes. It turns
  off 15 minutes after you disconnect."), since a running region costs money. Regions that are on
  switch right away.

## 0.6.2 (2026-12-04)

- **Regions: Turn Off.** Swipe a running region in Location (or right-click on the Mac) to turn it
  off now instead of after the idle time; devices on it switch to Home. Only devices that may start
  regions can turn them off (relay `/regions/stop`, satmuxctl acts on it).

- **Regions: dial the address.** A region just started could not be reached on networks whose
  resolver had cached its name as missing (looked up while it was off). The region list now carries
  each running region's IP and the app dials it, with the key still derived for the region's name
  and its certificate still pinned.

## 0.6.1 (2026-12-04)

- **Relay rebuild fix:** a key disk whose profile file had been emptied (an earlier failed keygen:
  `keygen > profile.txt` truncates before running) made `ground-relay.sh install` exit 1 after
  starting satmux, so `relay-vm.sh` stopped before the admin settings, the host firewall and SSH off
  (the 0.6.0 home relay rebuild). Printing a missing or empty profile no longer fails, and keygen
  writes to a temporary file first. Reproduced and verified with the real arguments.
- **Relay VM setup:** a failed `relay-vm.sh` run writes its reason to `/etc/issue` (shown above the
  console login prompt) and the console, since a hardened relay has no login; it also switches SSH
  off, so a failed run never leaves the relay half set up and open. A good run notes the version there.

- **Router page, redesigned** in the apps' style (light and dark): status, Stealth Mode switch, uplinks
  named Seat Wi-Fi 1/2 and Ethernet with Log In, the login banner with Done, connection numbers,
  Turn Off Satmux. Same actions and the same home-network and token checks.
- **Build:** the app build number defaults to the build time (YYMMDD.HHMM, UTC), so every upload is
  higher than the last one; the commit count went down on squash-merged or short branches.

## 0.6.0 (2026-12-03)

- **satmuxctl:** a device's profile (QR code) lists only that device's regions (up to 10), so it stays
  small however many regions other devices use.

- **Satmux page, redesigned** in the apps' style (light and dark): status, Devices (each opens its
  QR code, default location, may start regions, its regions with the recommended ones first,
  Remove), Regions (on, starting, off; Start and Stop), and **Settings** for everything that used to
  need server environment variables: Cloudflare token, zone and server name, home relay address,
  Vultr key, regions at once, turn off after, longest run, automatic regions. Secrets are stored in
  the data directory (mode 600), never shown again (only "Set …1234"); saving restarts satmuxctl.
  Settings from the page take precedence over the environment.
- **First-time setup in the browser:** without the domain settings, satmuxctl starts with a page
  that shows Settings only, instead of exiting.

- **Regions on request (app, relay, satmuxctl):**
  - **Location** lists Automatic, Home and this device's regions with latency (measured when a
    region is on, estimated from the distance when off). Choosing a region that is off starts it
    (about 2 minutes, Home stays connected meanwhile) and the app switches when it is ready. A
    region that doesn't answer falls back to Home.
  - **Per device:** up to 10 regions, chosen in the app (Choose Regions…, recommended first) or on
    the page; a default location set on the page, which the app follows until overridden there
    ("Use Default" puts it back); whether the device may start regions.
  - **Recommended regions**, near where satellite Wi-Fi reaches the internet: Amsterdam, London,
    Frankfurt, New York, Dallas, Los Angeles, Honolulu, Tokyo, Sydney, Mumbai.
  - **Vultr's live list:** satmuxctl reads Vultr's locations daily (cached), so new ones appear
    without a release.
  - **Cost:** a region stops 15 minutes after its last device disconnects
    (`SATMUX_IDLE_MINUTES`), however it was started; automatic starts don't restart it right away.
  - **How:** the region list rides along with the keyring push (signed separately, so older relays
    still accept the push); devices read it at `<stats_url>regions.json` and send wishes there;
    the relay returns them in the next push answer. Pushes every 15 s (`SATMUX_PUSH_INTERVAL`).
    Region VMs accept satmuxctl's pushes (from the home IP), which tells it when they are in use.

- **Apps, fix: Home Network reached nothing at home** although it showed Connected. The system
  sends from satmux's tunnel address, and the home VPN server (WireGuard/AmneziaWG allowed IPs)
  drops packets that don't come from the profile's own `Address`. Packets to home now leave with the
  profile's address and replies are mapped back (IP and TCP/UDP checksums updated incrementally,
  RFC 1624). Stealth Mode was not affected. The lab missed it because its test peer had its own
  address.

- **Apps, redesigned (iPhone and Mac):** the reviewed design, with wording like a paid app.
  - **Main screen:** the status ("Connected", "Singapore · Home") with Connect or Disconnect, then
    Location, Home Network with its status, Stealth Mode, Profiles and Diagnostics. Each switch has
    a one-line explanation.
  - **Location:** Automatic (fastest server) or Home (always your home IP address and country),
    plus the regions with Standby or Active. Replaces "Always Appear at Home".
  - **Welcome screen** on first launch with Scan QR Code; the + menu has Scan QR Code, Choose from
    Photos, Import File, Paste.
  - **Statistics:** Live (per second, from the device) and Last Hour (from the relay): latency with
    jitter, throughput, compression, round trips saved, site connect time, packet loss, each
    carrier's port and latency, session and server numbers.
  - **Local HTTPS Proxy** (stream mode) is always on; its switch moved to Diagnostics, Advanced,
    for troubleshooting apps that reject a system proxy.
  - **Mac:** a compact menu bar panel (status, Connect, Location, Home Network, Stealth Mode) and a
    Settings window (General with Open at Login, Profiles, Statistics, Diagnostics, Advanced).
    Profiles can be dropped on the window as a file or a QR code image.
  - **iPad:** a split view with the main screen as the sidebar and the chosen page beside it
    (Statistics first); a narrow window uses the iPhone layout.
  - The home city comes from the relay's own location lookup.
- **SatmuxKit:** `TunnelStats` reports each carrier (port, up, round trip) and when the tunnel came up.

- **Apps, home network and stealth mode (AmneziaWG):** import an Amnezia profile (an AmneziaWG
  `.conf` from the Amnezia app or a router) through Add profile (QR, photo, file or paste). It is
  kept in the keychain.
  - **Home network:** the profile's routes (your LAN; with a full-tunnel profile, the private
    ranges) go through AmneziaWG, and everything else stays with satmux. AmneziaWG's UDP goes
    straight to the server; when no handshake gets through within 10 s (UDP blocked, typically on a
    plane) it rides inside satmux, and after a network change it tries direct again. With a
    full-tunnel profile, internet UDP (calls, games) also uses AmneziaWG while direct works. When the
    profile names a home DNS server, every lookup goes there.
  - **Stealth (Amnezia only):** AmneziaWG carries everything, and no satmux connection is made.
  - The app shows a status line ("connected", "connected through satmux", "connecting…").
- **SatmuxKit:** `IPv4Prefix`/`RouteSet`, `UDPDatagram` (build and parse IPv4 UDP packets), engine
  hooks `upFilter`/`downFilter`/`writeToSystem`/`sendToRelay`, and `CarriedUDP` (a second tunnel's
  datagrams inside satmux).
- **Build:** `build-apple.sh` builds `SatmuxAWG.xcframework` (Go) when it is missing or stale, and
  the tunnel extensions link it.
- **Apps, Fast web (stream mode), on by default:** the tunnel extension runs a local HTTPS proxy on
  127.0.0.1 and sets it as the system proxy. Safari, URLSession and most apps send `CONNECT
  host:443`; the proxy answers at once and carries the connection as a satmux stream on the warm
  carriers, and the relay resolves the name and connects on the ground. A new HTTPS connection then
  costs one satellite round trip instead of three; in the GEO lab, pages took 1.67 s instead of
  2.95 s. The LAN, link-local and `.local` names bypass the proxy, and apps that ignore the system
  proxy keep using packet mode. Turn it off with the **Fast web** switch.
- **Apps, Add profile menu:** scan the QR code with the camera (iPhone/iPad), pick a photo or
  screenshot of a QR code (Vision reads it), open a profile file from Files, AirDrop or Mail (the
  iPhone app also opens text files), or paste. Any of them finds the `satmux://` link in what it is
  given.
- **Apps, Home only:** a switch that uses the home relay only, never a cloud region, so there is one
  exit IP (banks, logins).
- **SatmuxKit:** `StreamMux` (streams over the tunnel's carrier pool; a lost carrier resets its
  streams so apps retry), `LocalHTTPSProxy`, zlib inflate of relay data frames, and stream counts in
  the tunnel stats ("Fast web: N open").
- **AmneziaWG core (not yet in the apps)** in `apple/AmneziaWG`: amneziawg-go (AmneziaWG 2.0) with
  a TUN device fed by the satmux engine, and a send path switchable between direct UDP and carried
  inside satmux without dropping the session. It reads the client `.conf` from the Amnezia app or a
  router, has a C interface for the extension, and `scripts/build-awg.sh` builds the xcframework. A
  test does a real handshake with packets both ways, direct and then carried (`make awg-test`).
- **Router page and login mode:** `http://<router>/cgi-bin/satmux` shows the mode (satmux, stealth,
  off), each uplink (online, login page waiting, down) with its satmux carriers, and the relay.
  **Log in** routes the LAN's web traffic out of one uplink for 5 minutes so the airline's page ties
  that seat to it, then goes back to satmux. Changes only from the home networks, with a page token.
  The client gains `--status-file` (state as JSON every 2 s).
- **Router package (first version)** in `router/`: an OpenWrt package for travel routers (first
  target: GL.iNet Mango 2). It has the procd service with transparent TCP for the listed LAN
  networks, carriers bonded over the uplinks that are up, QUIC refused, a per-uplink captive-portal
  check and the side-switch hook (stealth mode). `router/README.md` explains the app versus the
  router, and the ports and networks. Lab test `scripts/lab/router-lab.sh`: a LAN device reached the
  origin through the relay in one round trip, and QUIC was refused in 0.13 s.
- **Client, several uplinks** (`--bind-iface wlan0,wlan1`, Linux): carriers are spread over the
  interfaces, for example two cabin Wi-Fi uplinks with one paid seat each, and the relay recombines
  them. An uplink that goes down has its carriers closed within a second, so apps retry at once on
  the other, and carriers move back when it returns. In the lab, 4 parallel downloads over two
  2.5 Mbit seats took 32 s instead of 64 s. One connection still rides one carrier, so a single
  download does not get faster.
- **Client, transparent mode** (`--transparent-port`, Linux): accepts TCP redirected from a LAN
  (REDIRECT), reads the original destination and opens it 0-RTT through the relay. This is the base
  of the travel-router mode: devices on its Wi-Fi need no app.
- **Client, silent carriers:** closed after 3 ping intervals (at least 30 s) without data, as the
  apps do. The client used to rely on the relay noticing.
- **Bonding lab** (`scripts/lab/bond-lab.sh`): two emulated seats; one uplink vs bonded vs an
  uplink lost mid-download; transparent mode.

## 0.5.1 (2026-12-03)

- **Long transfers through satmux ~4x faster on satellite links:** carriers and relay sockets no
  longer set fixed 2 MB socket buffers. On Linux a fixed size switches off TCP buffer autotuning and
  is capped by `net.core.rmem_max` (208 KB by default), so one long transfer over 600 ms ran well
  under 1 Mbit. In the lab, git clone of 20 MB through stream mode went from 196 s to 49 s.
- **SSH lab** (`scripts/lab/ssh-lab.sh`): a home VM over SSH from a plane, three ways (direct,
  WireGuard inside the satmux packet tunnel as AmneziaWG would ride it, satmux stream mode as a
  gateway): new session, command on an open session, git clone, scp.
- **Relay tuned for satellite links:** the relay raises the initial TCP window on its default route
  to 64 segments (`--initcwnd`, re-applied every 10 minutes), and `ground-relay.sh` turns off slow
  start after idle. A first response of up to ~80 KB then crosses a 600 ms link in one round trip
  instead of three, and warm carriers keep their speed. In the GEO lab, stream-mode page loads went
  from 2.18 s to 1.66 s.
- **GEO / Starlink lab** (`scripts/lab/geo-lab.sh`): a relay, a client and an HTTPS origin in
  containers, with an emulated satellite link (RTT, loss, per-seat rate). It compares direct,
  packet mode (the apps today) and stream mode. At 600 ms, 0.5% loss and 5/2 Mbit, with 6 parallel
  new connections, pages took 2.90 s direct, 2.95 s in packet mode and 1.66 s in stream mode (DNS
  not counted, which favours direct).
- **Relay in containers:** packet mode no longer fails when IP forwarding is already on but
  `/proc/sys` is read-only.

- **Apps, packet mode moved one packet and then stopped:** the tunnel engine held the packet-flow
  adapter weakly, and the apps hand it over without keeping it, so it was freed after the first
  batch. From then on no packet was read from iOS/macOS and every packet from the relay was
  dropped: connected, with no traffic. The engine now keeps it until it stops. Found by the lab
  operator from the relay's counters (one packet up, one down per session).
- **Apps, tunnel log:** the iPhone and Mac apps show a "Tunnel log" under the connection details:
  starts and stops of the tunnel extension with the reason, every reconnect of all carriers and what
  triggered it, and memory use. It is kept in the extension's own storage, so a run that iOS ends
  without a stop (a memory or CPU kill) shows up as such on the next start. Memory and reconnect
  counts show as rows too.
- **Apps, fewer reconnects:** the network watcher now reacts only to physical interfaces (Wi-Fi,
  cellular, Ethernet). It used to count the tunnel's own interface too, which changes whenever the
  carriers drop, and could tear every carrier down again in a loop. After a sleep shorter than a
  minute, carriers that are still up are kept.
- **Relay rebuilds:** a rebuilt relay VM failed to start once satmuxctl had pushed a keyring to its
  key disk. The key made at first boot was gone from the keyring but still in `devices.txt`, so the
  install tried to make it again, failed, and stopped before the relay started. Keys named in
  either file are now kept.
- **First-boot failures are visible without a login:** when `relay-vm.sh` fails, the cloud-init
  command prints the last lines of `/root/relay-vm.log`, which shows on the VM console and in
  `/var/log/cloud-init-output.log`.

## 0.5.0 (2026-12-03)

- **Relay health, without a login:** the home relay answers each keyring push with its counters and
  a self-check of the packet-mode path (tunnel device, IP forwarding, NAT and forward rules, the
  host firewall, failed tunnel writes, drops by reason). satmuxctl logs plain findings when they
  change and shows them on the page.
- **Page:** an "Open in the satmux app" button next to the QR code, so a profile opens straight in
  the app on the device that shows the page.
- **Port 8444 first, then 993, then 443:** profiles from satmuxctl dial 8444 first. On GEO cabins a
  split-TCP proxy on 443 accepts the connection and drops it later under load. Clients only move
  to the next port when one does not connect at all, so with 443 first they stayed behind that
  proxy, which is what satmux exists to avoid. 993 (mail over TLS) is the first fallback: business
  tiers keep it open and it is TLS from the first byte. 443 is last. Region relays use the same
  order.
- **Cloud relays:** the Vultr firewall group opens 993 as well, including on a group made by an
  older release. `relay-vm.sh --redirect-port P` (repeatable) forwards 993 and 443 to the relay.
  `--redirect-443` still works.
- **Automatic regions:** with `SATMUX_AUTO_REGIONS=on`, satmuxctl starts the cloud region nearest a
  device's exit point when that exit is far from home, for example a satellite ground station in
  Europe on a flight. It extends the region while the exit stays active, and the region expires a
  few hours after the last sighting.
- **Home relay:** a keyring push sent with `Accept: application/json` is answered with the relay's
  location and its clients' exit points from the last hour (city level, no addresses). Older
  satmuxctl still gets 204.
- **Page:** shows where traffic last exited and the recent automatic starts.

## 0.4.2 (2026-12-02)

- **Relay VMs:** `relay-vm.sh` switches off the image's own firewall (ufw or firewalld). Vultr's
  Debian images enable ufw allowing only SSH, which dropped 443 and 8444 while the relay ran.
- **`satmuxctl ddns --once`** prints the record it set.

## 0.4.1 (2026-12-02)

- **Relay first boot:** the setup waits for the dpkg lock that Debian's own apt timers hold on a
  fresh VM. Before, the relay could fail to install (the cause of the failed Vultr smoke test).
- **`--state-disk`** accepts `/dev/disk/by-id/...` paths.
- **`scripts/cloud-smoke.sh`:** an end-to-end check of the real Cloudflare and Vultr setup, with
  `--keep-on-failure` and `--cleanup-only`.

## 0.4.0 (2026-12-02)

- **Several relays per profile:** `relay=host:port~pin`, repeatable. The apps and the laptop client
  measure each relay at connect and use the fastest that answers. They re-check every 30 minutes or
  after 90 s without carriers, and switch only for a clear win. Names that don't resolve are skipped.
- **Per-relay keys** (`kd=1`): a relay holds only `HMAC(device key, relay name)`, never the device
  key. `keygen` keeps device keys in `devices.txt`. New commands: `derive-keyring` and
  `region-bundle`.
- **Cloud relays per region:** `satmuxctl relay up nl --hours 14` starts a fresh Vultr VM with the
  release and that region's bundle in its cloud-init.
  - It has a provider firewall (443 and 8444 only) and the host firewall, and SSH is off.
  - It gets the DNS name `nl.<base>` while it runs.
  - At most 2 run at once, for at most 48 h each. A reaper destroys expired relays.
- **Lab-managed keys:** satmuxctl holds the device keys and pushes each relay a signed keyring
  (Ed25519). The relay accepts a push only from the admin network, fresh, naming itself and with a
  newer serial; anyone else sees the usual 404. An internal page behind your login proxy handles
  devices (QR profiles) and cloud relays.
- **Apps:**
  - the stats show the relay in use;
  - **fixed:** saved profiles lost their fallback ports, so 443→8444 never worked after import.

## 0.3.1 (2026-12-02)

- **Relay VM, rebuilt rather than patched:** `scripts/relay-userdata.py` (`make relay-userdata`) writes
  a cloud-init file for a plain Debian 13 cloud image with the release embedded, checked against its
  SHA-256. `deploy/relay-vm.sh` keeps the keys on a separate disk, so devices keep their profiles
  across rebuilds. It also adds an nftables host firewall (internet only, no LAN),
  turns on unattended upgrades and switches SSH off.
- **Cloudflare token for satmuxctl:** no client IP filter, which would lock the token out exactly
  when the home IP changes.

## 0.3.0 (2026-12-02)

- **Carrier v5:** the client speaks first with a keyed, time-stamped hello. Without a valid key the
  relay looks like a plain web server (an nginx-style 404) on any port, including 443.
  - Replayed or stale hellos are refused.
  - v4 clients still work unless the relay is started with `--no-v4`.
  - Profiles carry `proto=5` and fallback ports (`alt=`). The apps and the laptop client rotate to a
    fallback port when a cabin proxy interferes.
- **Relay lockdown for a public port:**
  - Tunnel clients can reach only ping and the stats port on the relay itself.
  - Failed handshakes lead to bans: 10 a minute bans the source for an hour.
  - The systemd unit is sandboxed (`systemd-analyze security`: 2.5).
  - New `ground-relay.sh` commands: `profile`, `rotate-cert`, `--public-port`, `--alt-port`.
- **Relay stats in the apps:** a native screen on iOS and macOS with charts. It shows where traffic
  lands, compression savings and round trips.
- **satmuxctl:** a lab-side controller. Its first job is dynamic DNS: it keeps a DNS-only Cloudflare
  record on the home IP and touches only that name and names under it. Image
  `deploy/satmuxctl.Dockerfile`.

## 0.2.0

- Relay v4: TLS-pinned carriers, PSK keyring, limits, packet mode; iOS/iPadOS/macOS apps.
