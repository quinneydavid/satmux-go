# satmux on a travel router

The apps put **one device** through satmux. A travel router running satmux puts **every device on
its Wi-Fi** through it, without the app.

| | App (iPhone, iPad, Mac) | Router |
|---|---|---|
| Devices | the one it runs on | everything on its Wi-Fi or LAN port |
| Needs the app | yes | no |
| Web speed-up (stream mode) | apps that use the system proxy | all TCP, transparently |
| UDP (company VPNs, calls) | through the relay | through the relay (Rust client) |
| Airplane Mode (our Wi-Fi off) | | the router's side switch |

Target hardware: GL.iNet routers (OpenWrt inside), first the **Mango 2 (GL-MG1300)**: MT7621A
880 MHz, 128 MB RAM, dual-band Wi-Fi 5, one USB 3.0 port. Any OpenWrt router with Python 3 works
the same way.

## Ports and networks

| | Role |
|---|---|
| Built-in Wi-Fi (client) | the uplink: plane, hotel or airport Wi-Fi, joined from the router page, on 2.4 GHz when the network offers it |
| USB | a second uplink: a phone with USB tethering, a USB 4G/5G modem, or a USB Wi-Fi adapter |
| WAN Ethernet | a wired uplink, preferred when it is up |
| LAN Ethernet | the main network |
| Wi-Fi `satmux-XXXX` | the main network: internet through satmux at the fastest relay, and the home LAN (AmneziaWG) |
| Wi-Fi `satmux-XXXX-home` | the second network: internet through its exit (Home, the profile's own relay, one of your servers, or a VPN on one of them), its own password, off until switched on; only with a home connection |
| `satmux0` | the client's TUN device: UDP from the main network to the relay |
| `satmux1` | the second network's client's TUN device |

The two radios are split: the uplink gets one to itself, and our networks go on the
other at low power (12 dBm, a few rows). Planes offer 2.4 GHz, so the uplink joins there and our
networks run on 5 GHz (channels 36–48). A network seen only on 5 GHz (some hotels) is joined on 5 GHz
and our networks move to 2.4 GHz. Neither radio has to follow the other's channel, and the cabin
hears less of ours.

Three optional discreet Wi-Fi settings keep defaults unchanged:
- **Name presets** (each network's screen, `GET name_presets`, `state.name_presets`): keeps free text
  and offers phone-hotspot suggestions (`Pixel 9`, `Galaxy S24`, `AndroidAP_XXXX` per router, and
  `<first name>’s iPhone` when a first name is typed). Picking one fills Name; on the second network,
  saving a preset turns off follows-exit (`custom_name='1'`).
- **Hide Network Name** (each network's screen, `POST network {"net", "hidden"}`): sets
  `wireless.satmux_<net>_<radio>.hidden='1'` per network without affecting follows-exit.
- **Wi-Fi Range** (**Settings › Wi-Fi Range**, `satmux.main.wifi_range` `normal` | `short`): `short`
  lowers AP transmit power (target 4 dBm, clamped to the driver's supported non-zero `iwinfo
  txpowerlist` range) and keeps the router's own networks on 5 GHz only (2.4 GHz AP interfaces off).
  With the uplink on 5 GHz they run on 2.4 GHz instead, so the uplink's radio keeps full power. `normal` restores prior
  AP placement and transmit power; `/etc/init.d/satmux` syncs it on start via `routerapi wifi-range`.

`XXXX` is the last four characters of the router's serial number (GL.iNet factory data,
`/proc/gl-hw-info/device_sn`; the MAC address if there is none), so the name matches the label and
no two routers broadcast the same one. The main network starts with the Wi-Fi password printed on
the label. The second network (Settings › Second Network) has an exit: Home, one of the servers
you run (the profile's `srv=` list, from satmuxctl's Your Servers), or a VPN on one of them that
carries everything (the profile's `vpn=` list, exit `1`; listed under VPNs, uci `vpn:<id>`). Its name
follows the main one and its exit (`satmux-XXXX-home`, `satmux-XXXX-parents-house`,
`satmux-XXXX-work`, cut to 32 bytes) until you give it a name
of its own (`option custom_name '1'`); typing the followed name again makes it follow. Changing the
exit keeps its password. It gets a new password the first time it is switched on, shown once on the
page. The two networks are never bridged. It has its own fixed /24 (`SHARED_NET` in
the router API) and firewall zone: DHCP and DNS from the router, forwarding to `wan` only, no way to the main network.
Its uci names are still `shared` (`network.shared`, `br-shared`, zone `shared`,
`wireless.satmux_shared_*`, `satmux.shared` with `option exit 'home'`). A router has a home
connection when it has a profile, unless `option home_exit '0'`. Routers set up before 0.8.6 turn
their shared network into the second network on upgrade (renamed, password kept), or switch it off
when there is no home connection.

Uplink preference is route metrics: WAN 10, Wi-Fi 20, USB Wi-Fi 25, phone 30. The phone carries traffic only
when the other two are down ("Phone Backup", on by default). `/etc/hotplug.d/net/30-satmux-tether`
turns a USB network device with a tethering or modem driver (`ipheth`, `rndis_host`, `cdc_ether`,
`cdc_ncm`, `qmi_wwan`, `cdc_mbim`) into the `tethering` interface.

### USB Wi-Fi

A USB Wi-Fi adapter joins a second Wi-Fi network while the built-in radios keep theirs (or with the
phone): two uplinks at once (`wwan` and `wwan2`, both in `satmux.main.uplink` and the `wan`
firewall zone, with procd interface triggers restarting satmux when either comes or goes so
carriers spread over both). The router page shows both **Wi-Fi** and **USB Wi-Fi** on Home with
their network names and states, and captive-portal login (`login.sh`) works independently on each
uplink (e.g. two cabin seats). `/usr/libexec/satmux/usb-wifi.sh` (on plug-in and at every satmux
start) makes the adapter's radio the `wwan2` uplink and never an access point: GL.iNet's firmware
gives a new radio an open access point on the LAN, which it removes, sets `fils='0'` on
`satmux_sta2` and copies the built-in radios' country to the USB radio, and keeps the radio off
until a network is joined on it. Removing satmux turns USB radios off. The built-in radios keep our
networks.

#### Optional USB Wi-Fi driver (GL-MG1300, firmware 4.10.x)

Adapters with an in-kernel driver include MediaTek MT7610U (`kmod-mt76x0u`, USB vendor `0e8d`),
MT7612U (`kmod-mt76x2u`), and MT7921AU (`kmod-mt7921u`). On the GL-MG1300 running GL firmware
4.10.x, GL's ROM wireless modules and its `glinet_core` (`kmod-4.10.0/mg1300`) feed differ in
`CFG80211_TESTMODE`, so installing `kmod-mt76x0u` alone crashes the kernel. Instead,
**Settings › USB Wi-Fi Driver** (`/usr/libexec/satmux/usb-wifi-driver.sh`) installs all 11 matching
packages from `glinet_core` in dependency order (the 6 core wireless packages plus the 5 MT7610U
USB packages), removes the overlaid `mac80211.sh` copies so GL's ROM scripts remain active, sets
`wireless.satmux_sta2.fils='0'` and the USB radio's country, and reboots. Keep the USB adapter
unplugged during install; after reboot, plug it in to bring up **USB Wi-Fi**. **Remove** removes
the 5 USB packages, deletes the 6 overlaid core `.ko` files so the ROM modules return, and reboots.
When an `0e8d` USB adapter is plugged in without a driver, **USB Wi-Fi** shows a link directly to
the driver screen. The row is shown only when the router, firmware (4.10.x), and `glinet_core` feed
match.

## How it works

- `/etc/init.d/satmux` runs the satmux client with `--transparent-port`, and an nft rule redirects
  TCP from our networks to it. The destination is read from the redirected
  connection and opened 0-RTT through the relay. Private and router addresses are not redirected.
- QUIC (UDP 443) from those networks is refused, so browsers use TCP, which gets stream mode.
- UDP 4501 (GlobalProtect's IPsec channel) is refused too, so GlobalProtect uses its TLS connection,
  which gets stream mode.
- Other UDP to the internet (IPsec and IKEv2 on 500 and 4500, WireGuard, OpenVPN) goes through the
  relay with the Rust client: it opens `satmux0` (`--tun satmux0 --tun-table 202`), a packet-mode
  session to the same relay, and the relay assigns the tunnel address. Packets marked `0x5a02` use
  table 202 (`ip rule` priority 101) and are masqueraded to that address. The client puts the
  default route in table 202 while a carrier is ready and takes `satmux0` down after 3 s without
  one; then the table is empty and UDP leaves directly, as it does when the client is not running.
  A flow keeps the path it started on (conntrack mark). DNS to the router and private addresses
  stay direct. `satmux0` is in the wan firewall zone. `option vpn '0'` (uci only; the page no
  longer has a switch) turns this and the UDP 4501 rule off; the Python client has no UDP.
- With the second network on, a second client (procd instance `home`) runs on one relay only, its
  exit (`satmux.shared.exit`): `home` is the profile without its other relays; a server is
  `satmux://<key>@<server>:<port>?pin=<its pin>&name=..&proto=5&kd=1` built from its `srv=` entry
  (with `kd=1` the client derives that server's key from its name). A server no longer in the
  profile falls back to home. TCP from `br-shared` is redirected to it on port 18083, and its UDP
  uses `satmux1` (mark `0x5a04`, table 203, `ip rule` priority 102). It needs the Rust client; with
  the Python client the second network exits at the fastest relay like the main one.
- **A VPN as the second network's exit** (`satmux.shared.exit` `vpn:<id>`, from a `vpn=<server>~<id>~
  <label>~1~<cidrs>` entry whose server is the home relay or a `srv=` entry): the client connects to
  that server and runs with `--vpn-exit <id>`. It sends `POST /vpn/select {"exit": "<id>"}` to the
  server's tunnel gateway (`stats_url`, port 8445) from `satmux1` (`SO_BINDTODEVICE`, so the gateway
  sees the tunnel address) each time the device comes up or gets a new address, every 5 minutes,
  and every 10 s until the server answers (docs/PROTOCOL.md 3.5). The server routes only packet
  mode through a VPN, so all traffic from `br-shared` to the internet (TCP too, no stream redirect,
  QUIC allowed) is marked `0x5a04` and goes into `satmux1`. An `unreachable` default (metric 4096) in
  table 203 keeps it from leaving directly while `satmux1` is down. It needs `satmux1` (`option vpn
  '1'`); without it the second network exits at the VPN's server in stream mode. DNS still comes from
  the router. The server keeps one choice per device: the main network's UDP through that same
  server takes the VPN too.
- Wi-Fi off on the router page (`option wifi '0'`) turns our networks off: devices connect by
  Ethernet only. Turning it on again brings the second network back as it was.
- The client is the Rust one (`/usr/bin/satmux-client`, package `satmux-client`) when it is
  installed, else `satmux.py client`. `option client 'python'` in `/etc/config/satmux` picks
  Python. On the GL-MG1300 the Python client tops out at about 20 Mbit/s with one CPU thread busy.
- The client writes `/tmp/satmux-status.json` every 2 s: carriers ready per uplink, the median
  carrier round trip (`rtt_ms`, from PING/PONG), and since start the streams opened (`opens`) and
  satellite round trips skipped (`rtt_saved`: 1 per open, 2 when the relay resolves the name; the
  relay's own estimate).
- Table `inet satmux_acct` counts bytes per device address before the satmux redirect (prerouting
  for upload, postrouting for download), so traffic carried by satmux counts too. Its `paused` set
  holds the MAC addresses with Pause Internet on: those reach the router (DHCP, DNS, the page) and
  nothing else.
- Login mode (`/usr/libexec/satmux/login.sh`): for 5 minutes, web traffic from the LAN skips
  satmux and leaves through the Wi-Fi uplink only, so a captive portal sees the devices behind the
  router. It ends by itself, or with Done.
- **Stable Wi-Fi uplink MACs & Remember Sign-In.** Each Wi-Fi uplink (`satmux_sta` / `wifi` and
  `satmux_sta2` / `wifi2`) pins a stable MAC (`wireless.<sta>.macaddr` and `satmux.main.sta_mac` /
  `sta2_mac`, with GL repeater randomization turned off in `90-satmux`), so MAC-bound cabin
  sessions survive many drops without re-signing in. Tapping **Sign In** on an uplink that needs
  sign-in (`POST portal_start`) opens the airline's own HTTP or HTTPS page in the same tab through
  a recording reverse proxy on its own origin (`http://portal.satmux.router/satmux/portal/<uplink>/<cap>/…`)
  under a thin **Remember Sign-In** bar (switch on by default, **Done**; bar controls talk only to
  `_bar/remember` and `_bar/done` under that capability, and **Done** returns to
  `http://satmux.router/satmux/`). Serving the proxy on `portal.satmux.router` (and refusing router
  API/page requests on that Host and proxy requests on any other Host) keeps portal JS cross-origin
  from the router page and its host-only `satmux_session` cookie. The router fetches over
  `--interface` with a per-uplink cookie jar (cookies stay on the router, never the phone), strips
  CSP/HSTS/X-Frame-Options, rewrites links/forms/`Location` headers and wraps `fetch`,
  `XMLHttpRequest.open`, `form.action` and `location` assignments for the portal host(s) (home-LAN
  clients only, only while that uplink is in sign-in with an unguessable capability expiring with
  the sign-in or after 15 min idle, same registrable domain and redirect hosts, no private or
  router/portal destinations). Requests made to
  the portal (form POSTs, JSON XHR, multi-step switch-device flows) are saved to
  `/etc/satmux/signin/<sha256(ssid)[:16]>.json` (mode `0600`, root only) only once the captive
  check passes (**Signed in · Remembered** on Home). Payment pages (card-like fields or payment
  hosts) still work through the proxy and are never saved. **Open in Browser** stays as the
  fallback (`login.sh` passthrough). During the per-minute `watch` tick, if an uplink hits a portal
  and has a saved sign-in, `routerapi` re-fetches fresh hidden/CSRF tokens and replays over
  `--interface` with a fresh `/tmp` cookie jar (logging `satmux: signed in to <ssid>` on success;
  falling back to the captive pop-up after 2 failed tries so signing in again replaces the old
  recording). **Settings › Sign-Ins** lists remembered networks (`Remembered`, never secrets) with
  **Forget** (`POST forget_signin`); **Erase Router** removes all saved sign-ins and traces.
  Redacted recording/replay traces (URLs, field names and status codes, never secret or card
  values) are saved to `/tmp/satmux-signin-trace.json` and downloadable from Diagnostics
  (`GET signin-trace.json`).
- **Known plane Wi-Fi networks (`/usr/share/satmux/plane-wifi.json`).** Maps airline SSIDs and
  wildcard patterns to airline name, provider, kind (`internet` or `intranet-only`), optional portal
  hint host, and optional replay recipe id.
  - **Auto-join** (`option join_plane '1'`, **Settings › Join Plane Wi-Fi Automatically**): when
    Wi-Fi uplinks are down, `watch` scans and joins the strongest open `internet` plane network
    (built-in Wi-Fi first, USB Wi-Fi second) with a pinned MAC, skipping `intranet-only` networks
    (`ScootHub`, `Garuda Entertainment`, `Jetstar Entertainment+`, `FREE airasia wifi`) and letting
    existing user choices and `join_known` networks win.
  - **Airline display & intranet-only:** Home and uplink screens show `<Airline> · <SSID>`. On an
    `intranet-only` network, the uplink shows **No Internet on This Plane** and never loops sign-in
    checks or replays.
  - **Plane mode & recipes:** on a known plane `internet` network, `routerapi` (Python and Rust)
    keeps the uplink MAC pinned, sends a light HTTP keepalive every few minutes while online to
    prevent idle sign-outs (state in `/tmp/satmux-plane-state.json`), treats probe timeouts without
    a portal redirect as a satellite gap with exponential backoff (60 s to 600 s; no sign-in replay
    and no Can't Connect until probes answer again), and selects the entry's recipe and portal hint
    host during Remember Sign-In replay.
- The side switch is **Airplane Mode**. Toward the dot: Wi-Fi on. The other side: our networks stop
  broadcasting (`option airplane '1'`, their `satmux_*` wifi-ifaces disabled); the Wi-Fi uplink
  (joining the plane's network) and Ethernet stay up. GL.iNet's `/etc/rc.button/switch` runs
  `/etc/gl-switch.d/satmux.sh` (setup sets `switch-button.@main[0].func` to `satmux`), which runs
  `/usr/libexec/satmux/airplane.sh`. It reads the position from the switch itself (the Mango's is
  `gpio-496 "switch"`, active low: toward the dot reads `hi` in `/sys/kernel/debug/gpio`), so it is
  right whichever way the firmware names it, and runs `routerapi airplane on|off` when it changed.
  Every satmux start (and so every boot) checks it too. The Wi-Fi watchdog (`wifi-reload.sh
  --check`) leaves the networks off. The page shows a banner, and Settings shows Side Switch · Wi-Fi.
  Stealth Mode is gone; routers upgrading in mode `stealth` go back to `satmux`.
- **Captive sheet when offline or sign-in needed (`/usr/libexec/satmux/portal.sh`).** When a phone
  or laptop joins the router's Wi-Fi, what pops up depends on the router's state:

  | Router state | What the device sees |
  |---|---|
  | No uplink joined / no uplink up | Router page opens on the Wi-Fi screen to choose a network |
  | Uplink needs sign-in (`wifi` or `wifi2`) | Router page opens with **Sign In** (starts login mode and navigates to the uplink's sign-in page in the same sheet) |
  | Can't Connect (`blocked`) | `guard.sh` redirects web pages to Can't Connect (portal table off) |
  | Online (satmux connected, or Use Without Satmux) | Nothing: OS connectivity checks pass |

  Table `inet satmux_portal` (`priority dstnat - 5`) redirects TCP port 80 from both LAN networks
  (excluding private addresses and login mark `0x5a01`) to port 8089 (`302` to
  `http://satmux.router/satmux/`). While no uplink is up (`portal.sh offline`), it writes temporary
  `address=` entries for Apple, Android, Windows and Firefox check hostnames (`198.51.100.1`,
  outside `@private4`) to `/tmp/dnsmasq.d/satmux-portal.conf` so devices still send the HTTP check
  without upstream DNS; the entries are removed before probing an uplink that comes up and whenever
  the portal turns off. Driven by `routerapi` on every `watch` tick, immediately on uplink
  `ifup`/`ifdown` (`/etc/hotplug.d/iface/30-satmux-portal`), on `satmux` start, and on `join`,
  `forget_network`, `login`, `login_stop`, `use_direct` and `use_vpn` actions.
- **Satmux Can't Connect.** `routerapi sample` (every minute) also watches the client: no carrier
  for a minute while the uplink reaches the internet (captive.apple.com answers, so not a login
  page) and no relay port answers (`curl --connect-timeout 4` to the profile's port, its `alt`
  ports, 8444, 993 and 443 over the uplink) is Can't Connect (`/tmp/satmux-reach.json`).
  `/usr/libexec/satmux/guard.sh block` then sends the main network's web pages (TCP 80) to the
  router (port 8089, where nginx answers with a redirect to the router page) and drops everything
  else it would forward to the internet; TCP already goes to the client, which has no carrier, so
  nothing leaves unprotected. The page (for any device on the main network, signed in or not: only
  `try_again` and `use_direct` work without a session, with the setup token) says "Satmux Can't
  Connect" with **Try Again** (the client starts again; a minute to find a carrier) and **Use
  Without Satmux** (`guard.sh direct`: login mode's rules with no end) until the uplink network
  changes (another uplink, or Wi-Fi joined to another network). While blocked, `routerapi sample`
  keeps checking every 5 s for ~50 s (under a lock in `/tmp`) so a carrier coming back ends it
  within seconds and logs it.
  Login pages stay Login Required; no internet stays No Internet Connection. The second network is
  not guarded.
- **Use <VPN>** on Can't Connect: VPNs on the router, above Try Again. VPNs on your servers need
  Satmux to reach them, so only VPNs the router runs itself qualify, and a router has none by
  default. One is a uci section naming an OpenWrt interface that carries everything (e.g. `proto
  wireguard` with `kmod-wireguard` and `wireguard-tools`, `route_allowed_ips '0'`, in the wan zone):

      config vpn 'office'
      	option label 'Office'
      	option network 'wgoffice'

  `use_vpn {"id": "office"}` (open while blocked, like `use_direct`) runs `guard.sh direct wgoffice`:
  login mode's rules with no end through that interface (no gateway needed for `proto wireguard`),
  until the uplink network changes. The page then shows Connected · Office.

## The router page

`http://satmux.router/satmux/` (also the router's address, `/satmux/`). One page
(`/www/satmux/index.html`, `app.js`), state from a JSON API, `/cgi-bin/satmux-api/<path>`
(`/usr/libexec/satmux/routerapi`): the Rust one, `/usr/bin/satmux-routerapi` (package
`satmux-routerapi`, `rust/satmux-routerapi`), when it is installed, else
`/usr/share/satmux/routerapi.py`. Both answer the same requests the same way. `routerapi serve`
keeps the API running on `/var/run/satmux-api.sock` (`/etc/init.d/satmux-api`), and GL.iNet's nginx
sends API requests to it (`/etc/nginx/gl-conf.d/satmux.conf`), so a request doesn't wait about 1.6 s
for Python to start on the MT7621. When it isn't running, nginx falls back to the CGI.
Requests:

| | |
|---|---|
| `GET state` | everything the page shows: setup step, mode, uplinks, networks, devices, latency, speed tests |
| `GET scan` | Wi-Fi networks in range (`ubus call iwinfo scan`), strongest first |
| `GET name_presets` | phone-hotspot Wi-Fi name suggestions (optional `?first_name=…`) |
| `GET diagnostics.txt` | the state plus the satmux log, MAC addresses shortened |
| `GET signin-trace.json` | redacted captive-portal sign-in trace (URLs, field names, status codes; never secrets) |
| `POST <action>` | `setup_wifi`, `profile`, `setup_done`, `mode` (`satmux`, `off`), `join`, `login`, `login_stop`, `portal_start`, `forget_signin`, `device`, `forget`, `network`, `shared`, `shared_exit`, `try_again`, `use_direct`, `use_vpn`, `lan`, `settings`, `password`, `speedtest`, `install_usb_driver`, `remove_usb_driver`, `restart`, `erase` |
| `http://portal.satmux.router/satmux/portal/<uplink>/<cap>/…` | recording reverse proxy for an uplink in sign-in (separate origin, per-sign-in capability, home-LAN clients only, portal host(s) only, no private/router destinations) |

Access: until first setup sets the router password, the page is open to the home network. After
that it needs a session (`POST signin`, an `HttpOnly`, `SameSite=Strict` cookie, 7 days), and every
change needs the page token (`X-Satmux-Token`, an HMAC of the session). The second network gets
403 on everything. While Satmux Can't Connect, an unsigned device on the main network gets
`{"signin": true, "blocked": true, "token": .., "vpns": [..]}` and may post `try_again`, `use_direct`
or `use_vpn`. The router
password is also the `root` password (the GL.iNet admin page, SSH).

First setup takes three steps: the Wi-Fi name and password plus the router password; the router's key
(the satmux page's **Set Up Router** opens `http://satmux.router/satmux/#key=<satmux link>`; the
key travels after `#`, which the browser never sends, and the page removes it from the address bar
and history at once; a pasted link works too, and **Copy Router Link** gives one for a laptop plugged
into the router); done.

Devices come from DHCP leases and the neighbour table, names from `satmux.<device>` sections (or
the DHCP host name), reservations are `dhcp` host sections. Rates are the change in the
`satmux_acct` counters between two reads; today's totals live in `/tmp/satmux-acct.json`.

`routerapi sample` runs every minute from cron: one latency sample per minute (60 kept, for the
graph), today's `rtt_saved` and `opens` (Diagnostics: Fast Opens Today), carried across client
restarts, and Satmux Can't Connect. "Time Saved Today" is the saved count times the typical round
trip. The main page shows Quality: Good with at least 3/4 of the links (carriers) ready, Fair with
at least 1/4, else Poor; Diagnostics shows Links (`carriers of wanted`).

### Speed test

`POST speedtest` starts `routerapi.py speedtest` in the background (about 3 MB). The speed test
is Python in both APIs. Each test runs
**Direct** (the router's own connection over the active uplink: `curl --interface`, sockets bound
with `SO_BINDTODEVICE`) and **Satmux** (through the client's SOCKS port, `127.0.0.1:1080`), to the
same servers. There is no bandwidth test: the plane's link sets bandwidth either way.

| | Measured |
|---|---|
| Page Loads | Wikipedia, BBC News, GitHub, Apple: the page, then the first 12 scripts, stylesheets and images it names, 6 at a time (`curl -Z`), from the first request to the last byte. The side that goes first alternates per page. The headline is total Direct time over total Satmux time |
| Websites | `curl %{time_appconnect}` to three HTTPS sites, median |
| SSH | until the server's `SSH-2.0` greeting (github.com:22) |
| Email | until the IMAP greeting after TLS (imap.gmail.com:993) |
| Packet Loss, Jitter, Latency | Direct: 20 ICMP pings to 1.1.1.1. Satmux: 20 small HTTPS requests (a failed request counts as lost) |

The last 10 results are kept in `/etc/satmux/speedtests.json`.

## Install (first version, by hand)

1. `make rust-router`, then `scripts/build-router-ipk.sh dist` builds `satmux_<v>_all.ipk` and,
   when the Rust client was built, `satmux-client_<v>_mipsel_24kc.ipk`, without the SDK. Or build it with the GL.iNet/OpenWrt SDK for the router's target (Mango 2: `ramips/mt7621`):
   copy `router/openwrt/satmux` into the SDK's `package/` and run `make package/satmux/compile`.
2. Copy the `.ipk` files to the router and `opkg install` them, `satmux` first (it pulls in
   python3, curl, nftables and iwinfo). `/etc/uci-defaults/90-satmux` sets the uplink metrics,
   the `satmux.router` and `portal.satmux.router` names and the cron job.
3. `/etc/init.d/satmux enable && /etc/init.d/satmux start`, then open `http://192.168.8.1/satmux/`
   and follow setup.

## A plane on the desk

`scripts/lab/plane-wifi.sh` turns a Linux laptop into the plane's Wi-Fi: a hotspot the router
joins as its uplink, with a geostationary satellite (600 ms, loss, 8/2 Mbit), Starlink, a full
cabin, an outage, blocked ports, a proxy that resets 443 connections, or a login page. The phone
joins the router; everything between is real. The laptop reaches the internet by Ethernet, and its
own traffic to the router is never delayed.

    sudo scripts/lab/plane-wifi.sh up                 # Plane-WiFi / satmux-lab, 2.4 GHz
    sudo scripts/lab/plane-wifi.sh up --open --channel 11   # or open, like most cabins
    sudo scripts/lab/plane-wifi.sh portal on          # login page: only DHCP, DNS and port 80 before Connect
    sudo scripts/lab/plane-wifi.sh portal airline --minutes 3 --dns hijack   # seat, name and plan first
    sudo scripts/lab/plane-wifi.sh portal krisflyer --minutes 3 --mode seat --switch  # HTTPS form/seat/SPA with rotating CSRF and switch-device step
    sudo scripts/lab/plane-wifi.sh scenario walled    # sessions that run out: sign in again, three rounds
    sudo scripts/lab/plane-wifi.sh set geo            # or: scenario flight, or scenario matrix
    sudo scripts/lab/plane-wifi.sh down

On a real flight, `scripts/lab/plane-wifi.sh record 10 > flight.csv` saves the round trips and
loss; `replay flight.csv` plays them back on the hotspot.

## Status

Lab (`scripts/lab/router-lab.sh`): transparent TCP through the relay, QUIC refused, an uplink lost
mid-download. The API runs against a fake router in `tests/test_routerapi.py`, both of them
(`SATMUX_ROUTERAPI=<binary>` for the Rust one, in `make test`); the accounting rules
load in nftables 1.0.6. On a real Mango 2 (GL.iNet 4.x): Wi-Fi and USB-phone uplinks, joining 2.4
and 5 GHz plane networks, airline login pages, outage detection, the -home network and Forget This
Network are tested. Still to check there: GL.iNet's switch handler calling `gl-switch.d/satmux.sh`
(Airplane Mode), the `listen 8089` in `gl-conf.d` and the Can't Connect redirect. Still to
come: AmneziaWG for the router's kernel, signed automatic updates.
