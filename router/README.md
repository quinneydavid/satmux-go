# satmux on a travel router

The apps put **one device** through satmux. A travel router running satmux puts **every device on
its Wi-Fi** through it, without the app, and can bond **two paid cabin seats** into one connection.

| | App (iPhone, iPad, Mac) | Router |
|---|---|---|
| Devices | the one it runs on | everything on its Wi-Fi or LAN port |
| Needs the app | yes | no |
| Cabin seats | one | one or two, bonded (the relay recombines them) |
| Web speed-up (stream mode) | apps that use the system proxy | all TCP, transparently |
| Stealth Mode (AmneziaWG only) | the Stealth Mode switch | the router's side switch, or the page |

Target hardware: GL.iNet routers (OpenWrt inside), first the **Mango 2 (GL-MG1300)**. Any OpenWrt
router with Python 3 works the same way.

## Ports and networks

| | Role |
|---|---|
| Built-in Wi-Fi (client) | cabin uplink 1 (seat 1) |
| USB Wi-Fi adapter (client) | cabin uplink 2 (seat 2), optional |
| WAN Ethernet | a wired uplink (hotel, office, home), preferred when it works |
| LAN Ethernet | your laptop: the "satmux-home" network by default |
| Wi-Fi "satmux" | internet through satmux (no home network) |
| Wi-Fi "satmux-home" | home network (AmneziaWG) plus internet leaving from home; its own strong password |
| Wi-Fi "direct" (optional) | plain cabin internet: login pages, the airline's own streaming |

Every site sees one IP address, the relay's, whichever seat or carrier a connection uses.

## How it works

- `/etc/init.d/satmux` runs the satmux client with `--transparent-port`, and an nft rule redirects
  TCP from the listed LAN networks to it. The destination is read from the redirected connection
  and opened 0-RTT through the relay. Private and router addresses are not redirected.
- QUIC (UDP 443) from those networks is refused, so browsers use TCP, which gets stream mode.
- `--bind-iface` spreads the carriers over the uplinks that are up. An uplink that goes down has
  its carriers closed within a second, and they come back when it returns.
- `/usr/libexec/satmux/uplinks.sh` checks each uplink like an iPhone does (Apple's captive-portal
  page, through that interface only, all uplinks at once): online, login page waiting, or down.
- **The router page** (`http://<router>/cgi-bin/satmux`) shows the status, the Stealth Mode switch,
  each uplink's state with Log In, and the connection (from the client's `--status-file`). Changes are accepted only from
  the home networks (the "satmux-home" Wi-Fi, the LAN port) and with the page's token.
- **Log in** on an uplink with a login page waiting turns on login mode
  (`/usr/libexec/satmux/login.sh`). For 5 minutes, web traffic from the LAN skips satmux and leaves
  through that uplink only, so the airline's page ties the purchase to that uplink. Then it ends by
  itself, or with Done. Log in seat 1, then seat 2.
- The side switch runs `/etc/gl-switch.d/satmux.sh`: on is **Stealth Mode** (satmux stops and an
  AmneziaWG interface to your home VPN server carries everything), off is satmux.

## Install (first version, by hand)

1. Build the package with the GL.iNet/OpenWrt SDK for the router's target (Mango 2: `ramips/mt7621`):
   copy `router/openwrt/satmux` into the SDK's `package/` and run `make package/satmux/compile`.
2. Copy the `.ipk` to the router and `opkg install` it (it pulls in python3, curl and nftables).
3. On the satmux page, add a device for the router. Put its `satmux://` profile in
   `/etc/satmux/profile` (mode 600).
4. In `/etc/config/satmux`, list the uplink interfaces (`wwan`, the USB adapter's interface, `wan`)
   and the LAN networks to redirect, then `/etc/init.d/satmux enable && /etc/init.d/satmux start`.
5. Optional: GL.iNet's System > Toggle Button Settings, choose "satmux" for the side switch.

## Status

Tested in the lab (`scripts/lab/router-lab.sh`, `scripts/lab/bond-lab.sh`): transparent TCP through
the relay, QUIC refused, two uplinks bonded, an uplink lost mid-download. Not yet tested on a real
Mango 2. The page renders in OpenWrt 23.05 userland, and login mode routes LAN web traffic out of
one uplink in the lab. Still to come: the Wi-Fi networks set up by the package, and AmneziaWG for
the router's kernel.
