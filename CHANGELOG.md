# Changelog

## 0.9.4 (2026-12-16)

- **Router: discreet Wi-Fi options.** All three are optional (defaults unchanged), implemented across
  both Python (`routerapi.py`) and Rust (`satmux-routerapi`) APIs, the router page, `demo.js`, and
  `/etc/init.d/satmux`:
  - **Phone-hotspot name presets** (`GET name_presets`, `state.name_presets`): each network's edit
    screen keeps free text and offers **Pixel 9**, **Galaxy S24**, **AndroidAP_&lt;4 digits&gt;**
    (deterministic per router), and **&lt;First Name&gt;’s iPhone** when a first name is typed.
    Picking one fills the Name field and applies on Save; on the second network, saving a preset
    turns off follows-exit just like any custom name.
  - **Hide Network Name** (`POST network {"net", "hidden"}`, `wireless.satmux_<net>_<radio>.hidden`):
    per-network switch on both the main and second network screens without disturbing follows-exit
    naming.
  - **Wi-Fi Range** (`satmux.main.wifi_range`: `normal` | `short`, **Settings › Wi-Fi Range**):
    **Short** lowers AP transmit power (target 4 dBm, clamped to the radio's hardware limits via
    `ubus call iwinfo txpowerlist`, never 0) and runs the router's own networks on 5 GHz only
    (2.4 GHz AP interfaces off). With the uplink on 5 GHz, they run on 2.4 GHz instead, so the
    uplink's radio keeps full power.
    **Normal** restores prior AP placement and transmit power; `/etc/init.d/satmux` syncs the
    persisted setting on start via `routerapi wifi-range`.
- **Router: knows plane Wi-Fi networks.**
  - Ships `/usr/share/satmux/plane-wifi.json` (89 SSID/wildcard entries across all 31 major airlines
    plus zero-portal and Starlink carriers, including `"intranet-only"` cabin portals such as
    `ScootHub`, `Garuda Entertainment`, `Jetstar Entertainment+` and `FREE airasia wifi`).
  - Auto-join (`satmux.main.join_plane`, on by default, **Settings › Join Plane Wi-Fi Automatically**):
    when Wi-Fi uplinks are down, scans and joins the strongest open known plane `"internet"` SSID
    (built-in Wi-Fi first, USB Wi-Fi second) with a pinned MAC, never auto-joining `"intranet-only"`
    networks and always letting existing user choices and `join_known` networks win.
  - Airline labels and intranet-only handling: Home and uplink screens display `<Airline> · <SSID>`
    (e.g. `Singapore Airlines · KrisWorld`); `"intranet-only"` uplinks show **No Internet on This
    Plane** and skip captive-portal check and replay loops.
  - Plane mode on known plane networks (`routerapi`, Python and Rust): pins the uplink MAC, sends a
    light HTTP keepalive every few minutes while online (4 min default; 3 min for Telekom FlyNet /
    Turkish recipes), backs off exponentially on probe timeouts without a portal redirect (satellite
    gap — no sign-in replay and no Can't Connect until probes answer again), and feeds the airline's
    recipe and portal hint host from `plane-wifi.json` into Remember Sign-In replay.
- **Router: Remember Sign-In for airline Wi-Fi.**
  - Stable uplink MACs: `routerapi` (Python and Rust) pins a deterministic locally-administered MAC
    on `satmux_sta` (`wifi`) and `satmux_sta2` (`wifi2`) across reconnects, band changes and
    reboots; `usb-wifi.sh` and `90-satmux` disable MAC randomization (`repeater.@main[0].random_mac=0`
    and `macaddr='random'`).
  - Recording reverse proxy (`POST portal_start`, `http://portal.satmux.router/satmux/portal/<uplink>/<cap>/…`):
    tapping **Sign In** opens the airline's own HTTP or HTTPS page in the same tab (captive-sheet
    compatible) on its own origin (`portal.satmux.router`, separate from `satmux.router` so the
    host-only router session cookie and CSRF token are never exposed to portal JS) under a thin
    **Remember Sign-In** bar (switch on by default, **Done**, talking to `_bar/remember` and
    `_bar/done` under the per-sign-in capability, with **Done** navigating back to
    `http://satmux.router/satmux/`). The router fetches over `--interface` with its own cookie jar,
    strips CSP/HSTS/X-Frame-Options and upstream cookies, rewrites links/forms/`Location` headers
    and wraps `fetch`, `XMLHttpRequest.open`, `form.action` and `location` assignments to the portal
    host(s) (home-LAN clients only, only while that uplink is in sign-in with an unguessable
    capability expiring with the sign-in or after 15 min idle, same registrable domain and redirect
    hosts, no private or router/portal destinations). Whatever the airline asks (seat number, last
    name, loyalty login, voucher, terms, switch-device step) is recorded in order and saved only
    once the captive check passes (**Signed in · Remembered** on Home). **Open in Browser** remains
    as the fallback.
  - Payment pages (card-like fields such as `cc-number`, `cvc`, `exp`, or payment provider hosts)
    still work through the proxy and are never saved or replayed.
  - Automatic replay in `watch()` (Python and Rust): detects a captive portal on an uplink with a
    saved sign-in, re-fetches live hidden/CSRF tokens and replays over `--interface` with a fresh
    `/tmp` cookie jar, logging `satmux: signed in to <ssid>` on success; after 2 failed tries
    (e.g. a new seat on the next flight), falls back to the captive pop-up so signing in again
    replaces the saved recording.
  - Storage and management: recipes saved in `/etc/satmux/signin/<hash>.json` (mode `0600`, root
    only); secrets are never returned by the API or shown on the page. **Settings › Sign-Ins**
    lists remembered networks with **Forget** (`POST forget_signin`), and **Erase Router** removes
    them all. Redacted traces (URLs, field names and status codes, never secret or card values) are
    written to `/tmp/satmux-signin-trace.json` and downloadable from Diagnostics (`GET signin-trace.json`).
  - Lab: `scripts/lab/plane-wifi.sh portal krisflyer` adds HTTPS portal variants (`--mode form|seat|spa`
    with JS `fetch` JSON, optional `--switch` second step, session cookie, rotating CSRF token and
    expiring sessions).
- **Router: page opens by itself when there's no internet.** When no uplink is up or an uplink
  needs sign-in (`wifi` or `wifi2`), `portal.sh` (`inet satmux_portal`, driven by `routerapi` on
  each watch tick, uplink `ifup`/`ifdown` hotplug, and `join`/`login` actions) redirects LAN HTTP
  (both LAN networks, excluding private addresses and login mark `0x5a01`) to port 8089 (`302` to
  `http://satmux.router/satmux/`), and adds temporary `/tmp/dnsmasq.d/satmux-portal.conf` entries
  for Apple, Android, Windows and Firefox captive checks while offline. Turns off as soon as the
  router is online, on Use Without Satmux, in Can't Connect (`guard.sh`), or during Sign In. The
  page opens directly on the Wi-Fi screen when offline and navigates in the same captive sheet on
  Sign In.
- Router: while Can't Connect is active, the per-minute check keeps polling every 5 s for ~50 s
  (with a lock file to prevent overlapping runs) so recovery clears within seconds instead of
  waiting for the next minute, and logs `satmux: can't connect cleared`.
- **Router: dual Wi-Fi.** Captive-portal login (`login.sh`, `routerapi` Python and Rust) now tracks
  and runs per uplink (`wifi` and `wifi2`) so two Wi-Fi uplinks can each sign in to their own
  portal. Home shows both Wi-Fi uplinks and which uplink needs signing in. `90-satmux` adds `wwan2`
  to the `wan` firewall zone and `usb-wifi.sh` sets `fils=0` and the built-in radio's country on
  the USB radio.
- **Router: optional USB Wi-Fi driver.** Settings › USB Wi-Fi Driver (`usb-wifi-driver.sh`,
  `usb_driver` state, `install_usb_driver` and `remove_usb_driver` in both Python and Rust APIs)
  installs or removes the self-consistent 11-package MT7610U driver stack on GL-MG1300 running GL
  firmware 4.10.x (adapter unplugged during install, reboots automatically). When an `0e8d` adapter
  is plugged in without a driver, USB Wi-Fi links straight to the driver screen.

## 0.9.3 (2026-12-15)

- **API Keys.** A new section on the control page: create keys with a name, what they can change
  (Devices, Your Servers, VPNs, Settings; none is view only) and an expiry, see when each was last
  used, revoke them. A key is shown once; satmuxctl keeps only its SHA-256 (`api-keys.json`, 0600).
- satmuxctl: REST API under `/api/v1/` (OpenAPI 3.1 at `/api/v1/openapi.json`, reference at
  `/api/v1/`) and an MCP server at `/mcp` (Streamable HTTP, `2025-06-18`), by API key only; the
  login header is refused there. Tools are listed per key. No key sees device or VPN keys, the
  signing key, other keys or secret settings. Failed tries share the automation token's limit.
  Expose both paths without the login proxy (docs/API.md, docs/SETUP.md, docs/SECURITY.md).
- **Android: Connect On Demand.** Settings › Connect On Demand: Connect Automatically, Except on
  These Networks (Wi-Fi, with Add Current Network and Add Network…), On Mobile Data, and Always-on
  VPN (opens the system's VPN settings). Disconnecting by hand pauses it until the next Connect; Use
  Without Satmux skips that network until it changes. Wi-Fi names need location access, asked for
  only on Add Current Network.
- **Live stats on Home.** iPhone, iPad, Mac, Android and Windows: while connected, Home shows live
  Download (blue) and Upload (orange) throughput with a 60-second line chart (compact in the Mac
  menu bar; Windows tray shows throughput and summary info lines), followed by three tiles: Latency,
  Saved (compression saving %), and Connected For. Quality is removed from Home; disconnected Home
  shows only status, Your VPNs, and Details. Statistics is renamed to Details across all entry
  points, with "Not connected." when disconnected and explanatory footers removed.
- **Your VPNs on Home.** iPhone, iPad, Mac, Android and Windows: below Download, Upload and Quality,
  the VPNs that reach only some addresses (on the device, and `vpn=` VPNs that aren't exits), each
  with a switch (Windows: a check in the menu). The second line shows its addresses, or while
  connected and on, Connecting… or Not Reachable. A switch turned while disconnected applies at the
  next connect. Hidden when there are none; the "Home network via" line is gone.
- **VPN names.** Add VPN fills in the name from the file name, else the server's first label (its
  domain's when the first looks random), never Home. In every app and on the control page a VPN may
  not share a name with an exit (Automatic, Home, a region, one of your servers) or another VPN:
  "Name already used." VPNs named like one are renamed "<name> VPN" once.
- Apple: a VPN that is off reads Off in Settings right away.
- **Router: a VPN as the Second Network's exit.** Second Network › Exit lists your VPNs that carry
  everything (`vpn=` with exit 1, on the home relay or one of your servers) under VPNs. With one
  chosen, the second network's client connects to that VPN's server, and all of that network's
  traffic (TCP too) goes into `satmux1` instead of stream mode; nothing leaves while it is down. The
  name follows the VPN (`satmux-XXXX-work`).
- satmux-client: `--vpn-exit <id>` (with `--tun`) chooses that VPN as the exit on the server's tunnel
  gateway (`POST /vpn/select` through the TUN device), each time the device comes up or gets a new
  address, every 5 minutes, and every 10 s until the server answers.
- **Router: Use <VPN> on Can't Connect.** The page lists VPNs on the router (a `config vpn` section
  in `/etc/config/satmux` naming an OpenWrt interface, e.g. `proto wireguard`) above Try Again.
  Choosing one sends the main network through that interface until the uplink network changes. VPNs
  on your servers need Satmux to reach them, so they are not offered; a router has none by default.
- **Windows: reconnects after sleep and on another network.** Interface and route changes
  (`NotifyIpInterfaceChange`, `NotifyRouteChange2`, and the default route every 5 s) and wake
  (`WM_POWERBROADCAST`, or the timer stopping on Modern Standby). On another network the routes
  outside the adapter move to the new gateway (old ones out first, one route per address), Allow
  Local Network Access applies to the new local network, every carrier dials again, the VPNs on
  this PC start again and server VPNs get `/vpn/select` again. After a long sleep the carriers dial
  again. Nothing back within 30 s: Satmux connects from the start (login page, Can't Connect). The
  tray shows Reconnecting… meanwhile.
- Windows: `satmux.router` stays outside the tunnel when it resolves to a private address, as in
  the iPhone and Mac apps, also at Can't Connect; asked of the gateway again on another network.
- Rust core: `Inner::reconnect` (what `Engine::reconnect` does, from another thread).
- satmuxctl: `SATMUX_TRUSTED_PROXIES` (CIDRs, environment only). Behind a listed proxy, the automation
  API counts failed tries and logs by the caller's address from `X-Forwarded-For`, so one caller no
  longer locks out the rest. From other peers the header is ignored.

## 0.9.2 (2026-12-14)

- satmuxctl: automation API for tests (`SATMUX_AUTOMATION_TOKEN`, off when unset). Pair, approve,
  decline and remove servers and read their state under `/api/automation/`, by bearer token only;
  the login header is refused there. Failed tries: 10 a minute per address, then 429 for 10
  minutes. Settings shows whether a token is set (docs/SETUP.md, docs/SECURITY.md).
- **OpenVPN on your servers.** Add VPN takes `.ovpn` profiles (TUN, certificates inline). Options that
  run scripts or that the server does not take are removed and listed. A profile that needs a username
  and password asks for them; they are stored like keys and pushed only to the server it runs on. The
  relay (satmux.py and Rust) runs `openvpn` with the config through a pipe and the sign-in over its
  management socket, nothing on disk; routes stay the relay's (`--route-noexec`). Routes, DNS and
  domains the OpenVPN server pushes become the VPN's reaches: in the push report, on the page ("Set by
  Server" until it connects), in `/vpn.json` and in the device link. OpenVPN never runs in the apps.
  `ground-relay.sh install` installs the `openvpn` package. `--vpn-openvpn PATH`.
- Relay (satmux.py): a blackhole route with metric 4096 under each VPN route, like the Rust relay.

## 0.9.1 (2026-12-14)

- Docs: README refreshed with screenshots.
- Apps: "Included with your plan." under the Satmux regions only when the profile has `plan=1`.
- Rust relay: VPNs on your servers, like `satmux.py` (docs/PROTOCOL.md 3.5): the signed `vpns` list,
  keys in memory only, wireguard-go or amneziawg-go, routes per device, `vpns` in the push report,
  and `/vpn.json` and `POST /vpn/select` on the tunnel gateway. A VPN whose process ends drops its
  packets until it runs again.
- **Android: Your VPNs work.** WireGuard and AmneziaWG profiles run on the phone inside Satmux's
  VPN interface (amneziawg-go, built with the NDK as `libsatmuxawg.so`, the Rust core routes to
  it): each destination goes to the VPN whose Reaches match it most specifically, the exit VPN
  takes the rest. Each VPN's UDP goes direct, or inside the carriers where UDP is blocked. With a
  VPN as the exit and no relay answering, Use <VPN> runs it alone. On by default
  (`-Psatmux.deviceVPNs=false` turns it off). Configs are sealed with AES-GCM under an Android
  Keystore key; earlier plain ones are sealed on first read.
- Android: DNS by domain. Names under a server VPN's domains, or a search domain in a VPN's DNS
  field (`corp.example`), go to that VPN's resolvers.
- AmneziaWG glue: `awg_listen_port` (the direct socket's port).
- **Windows: VPNs on this PC.** WireGuard and AmneziaWG VPNs added with Add VPN… now run, in the
  app on the Satmux adapter (BoringTun's WireGuard, no extra driver). Each destination goes to the
  VPN whose AllowedIPs match it most specifically; a VPN that carries everything is an exit under
  Exit ▸ Your VPNs and is offered at Can't Connect (Use <VPN> runs it alone). Its UDP goes straight
  to its server, and inside Satmux when UDP is blocked. An exit VPN's DNS becomes the adapter's; a
  split VPN's domains go to its DNS through the Name Resolution Policy. The menu shows each one's
  state (Connected, Connecting…, Not Reachable). Two VPNs on one range: "Office and Lab both use
  198.51.100.0/24." libc 0.2.180 in every crate (BoringTun needs it).

## 0.9.0 (2026-12-13)

- **Apps: new design (iPhone, iPad, Mac).** Home shows the status, the exit ("Automatic · Singapore
  (Satmux) · 35 ms"), Connect, and Download, Upload and Quality. Settings (the gear) holds VPNs,
  Statistics, Diagnostics, Connect On Demand, Control Page and About. First run: Scan QR Code or
  Paste Link. On the Mac the menu bar panel is Home; the Settings window has the same pages.
- **Apps: Exit.** Automatic picks the fastest relay; one of your own servers wins when it is within
  20 ms of the fastest region (a region that is off counts a minute to start). Then the Satmux
  regions (`relay=`, fastest three, the rest under More), Your Servers (the home relay and `srv=`
  servers, by label) and Your VPNs (VPNs that carry everything). Allow Local Network Access (off by
  default); the travel router's page stays reachable either way. Replaces Location.
- **Apps: Your VPNs.** WireGuard and AmneziaWG profiles (amneziawg-go runs both), several at once:
  each destination goes to the VPN whose Reaches match it most specifically, the rest through
  satmux. Two VPNs with the same range can't both be on. Reaches and DNS are filled in from the
  profile and editable; for a profile that carries everything the app suggests its own network. Each
  VPN's UDP goes direct, or inside the carriers where UDP is blocked. Home Network and Stealth Mode
  are gone: their profile becomes a VPN named Home (Stealth Mode: that VPN as the exit).
- **Apps: Can't Connect.** When the internet works but no relay answers on 8444, 993 or 443 and
  there is no login page, the tunnel holds all traffic, says "Can't connect on this network." and
  the app offers Use <VPN>, Try Again or Use Without Satmux (until the network changes).
- **Apps: your servers and their VPNs.** The app reads your servers (`srv=`) and the VPNs they run
  (`vpn=`, docs/PROTOCOL.md 3.5). Through the gateway of the server the tunnel runs through it reads
  `/vpn.json` (state) and sends its choice with `POST /vpn/select`, again after every reconnect. Names
  under a chosen VPN's `domains` go to its `dns`; a server VPN as the exit answers all DNS. A server
  that answers 404 shows its VPNs as Unavailable.
- **Android: the same design.** Home (status, the exit line, Connect, Download, Upload, Quality,
  Statistics), Exit (Automatic, Satmux regions with latency and Fastest, Your Servers, Your VPNs,
  Allow Local Network Access), Settings (VPNs, Statistics, Diagnostics, Control Page, About), the
  server VPN pages and the new first run. Can't Connect holds traffic, posts a notification and
  offers Try Again or Use Without Satmux; a login page shows Wi-Fi Login Needed. Replaces Location.
- **Android: your servers and their VPNs.** The app reads `srv=` and `vpn=`, picks among your
  servers like the Apple apps, and talks to the server's tunnel gateway (`/vpn.json`,
  `POST /vpn/select`, `regions.json`) through the tunnel: the app is outside its own VPN, so the
  Rust core sends that request as packets inside the tunnel (`SatmuxCore.gateway`). A server VPN as
  the exit answers all DNS. Not yet: DNS by domain for server VPNs.
- **Android: VPNs on this device, not yet.** Their profiles, routing table, Add VPN and VPN pages
  are in place behind a build flag (`-Psatmux.deviceVPNs`, off); the WireGuard packet path inside
  the one Android TUN is still to come.
- **Windows: the same design in the tray menu.** The status ("Connected · Automatic · Singapore
  (Satmux)"), Connect, Exit (Automatic, Satmux regions with latency and the fastest marked, Your
  Servers, Your VPNs), VPNs (server VPNs with a check to turn them on, Add VPN… for a `.conf`), Allow
  Local Network Access (off: the local network goes through Satmux too), Paste Link, Diagnostics….
  Server VPNs work as in the other apps; their `domains` go to their `dns` through Windows' name
  resolution policy. Can't Connect holds traffic, shows "Can't connect on this network." and asks
  Try Again or Use Without Satmux. VPNs on this PC are listed but not available yet. The tray icon
  is the app's own (tray-icon is gone), so the menu is current each time it opens.
- **Rust core: `srv=` and `vpn=`.** The profile parser reads your servers and their VPNs; your
  servers join the relays the apps can use (Android and Windows).

- **satmuxctl: Your Servers.** Servers you run besides the home relay, each with a name people see
  (`Parents’ House`) and a DNS name (`parents-house.vpn.example.com`). satmuxctl pushes each one the
  keyring derived for its name, pins its certificate on first contact and, with Cloudflare, keeps an
  A record for a public IPv4. Profiles list pinned servers in a new `srv` parameter that current apps
  ignore. The page has a Your Servers section (status, connected devices, version, last update; Add
  Server, Edit, Remove Server). Devices get a display name (`Work Laptop`) and can be renamed.
  Setup: docs/SETUP.md, "More servers".
- **Pairing new servers.** Add Server makes a one-time code (4 characters, 15 minutes) and an install
  command with satmuxctl's key, the server's name and `--pair CODE@<home relay>`. The new relay posts
  the code, its address and its certificate pin to the home relay (`satmux.py pair`, run once by
  `ground-relay.sh install --pair`; `satmux.py server --pair` does the same on start). The home relay
  keeps requests only for codes satmuxctl has open (sent with each push), limited in size, rate and
  number, and returns them in its push report. The page shows each one with Approve and Decline;
  Approve adds the server with the pin from the request, checked on the first push. Enter Address
  Instead keeps the manual way. The Rust relay answers pairing requests too. Security: docs/SECURITY.md.
- **One-command server install.** Add Server's command is now
  `curl -fsSL https://github.com/quinneydavid/satmux-go/releases/download/vX.Y.Z/relay.sh | sudo sh -s -- --pair ...`,
  for satmuxctl's own version. `deploy/relay.sh` downloads the relay bundle of that release, checks
  its SHA-256 (written into relay.sh at release time), unpacks it and runs `ground-relay.sh install`.
  Debian and Ubuntu only; off x86_64 the bundle's Rust relay is left out and satmux.py runs. A new
  release workflow builds `satmux-relay-X.Y.Z.tar.gz`, `relay.sh` and `SHA256SUMS`
  (`scripts/relay-release.py`, `make relay-release`) and attaches them to the v* release.
  Installing from a git checkout still works: docs/SETUP.md, "More servers".
- **Device status.** Relay push reports list each device: connected now, last seen, carriers. The
  page merges the reports of all your servers into a Status column on Devices ("Connected · Home",
  "Last seen 2 h ago").
- **Router: Second Network.** Settings › Second Network: on or off, Exit (Home or one of your
  servers from the profile's `srv` list), Name, Password. Its client connects to the chosen server.
  The name follows the exit (`satmux-2062-home`, `satmux-2062-parents-house`) until you give it one
  of its own; the password stays when the exit changes.
- **Router: Airplane Mode on the side switch.** Away from the dot, our Wi-Fi networks stop
  broadcasting; joining the plane's Wi-Fi and Ethernet keep working. Read from the switch itself,
  also at boot. The page shows a banner. Stealth Mode is gone (routers in it go back to satmux).
- **Router: Satmux Can't Connect.** When the uplink reaches the internet but no relay port answers
  (8444, 993, 443), devices' web pages go to the router page: Try Again, or Use Without Satmux until
  the network changes. Nothing leaves unprotected until then. Login pages still show Login Required.
- **Router page wording.** Quality (Good, Fair, Poor) replaces Carriers on the main page;
  Diagnostics shows Links and Fast Opens Today. Accelerate VPN is no longer a switch (always on).
  "Satmux Link" is now "Device Link".

- **VPNs on your servers.** A VPNs section on the page imports WireGuard and AmneziaWG profiles
  (Choose File, drop or Paste) and runs each on one of your servers (Runs On, never a region) for the
  devices you tick. Reaches (addresses, DNS) comes from the profile. A VPN that reaches everything is
  an exit choice; any other reaches its ranges whenever it is on. Several can run at once (longest
  prefix wins; overlapping ranges are flagged). Each push carries that server's VPNs, keys included,
  signed on their own (`satmux/vpns/1`); satmux.py runs them with wireguard-go or amneziawg-go,
  keeps the keys in memory only and reports each VPN's handshake and traffic. Devices get a `vpn`
  profile parameter per VPN and choose through the tunnel gateway (`GET /vpn.json`,
  `POST /vpn/select`). The apps follow in another release; the Rust relay ignores VPNs for now.
  Contract: docs/PROTOCOL.md 3.5. Security: docs/SECURITY.md, "VPN keys".

## 0.8.8 (2026-12-13)

- **satmuxctl page for desktop.** A sidebar (Devices, Regions, Settings) and a devices table with Copy
  Link, QR Code and Edit on each row. Add Device asks the type (iPhone or iPad, Android, Mac, Windows
  PC, Router) and shows that device's set-up steps: a QR code for phones, Copy Link and Paste Link for
  Mac and Windows, Set Up Router for routers. Settings moved off the devices page.
- **Router packages: no stale Rust binaries.** `scripts/build-router-ipk.sh` stops when a binary is
  older than the Rust sources (the first 0.8.7 packages built here carried the day before's router API).

## 0.8.7 (2026-12-12)

- **Router: Forget This Network.** Wi-Fi › Known Networks lists the networks the router has joined;
  each has Forget This Network. Forgetting the network in use leaves it (our networks go back to
  5 GHz). Tapping the joined network opens the same page.
- **Router: our Wi-Fi networks come back if a radio fails to start them** (found on a real Mango 2).
  After a radio switched from joining a network back to access points, the firmware sometimes left
  both networks down. Each Wi-Fi reload is now checked twice, 15 s apart, and once a minute; a
  radio whose networks have no interface is started again.
- **Router: the Wi-Fi list sees every 5 GHz channel** (found on a real Mango 2 with a plane on
  channel 149). The 5 GHz radio runs our networks, and an access point scans only its own channels
  (36–48), so Join fell back to 2.4 GHz and the router stayed offline. A radio without a station
  now scans through a temporary one, four channels at a time (one long scan returns stale results
  or hangs on this chip), skipping radar channels and counting only fresh results. Join no longer
  joins a network nobody sees: it says "Can't find" it.
- **Windows app, first cut** (`make windows`, docs/WINDOWS.md): a tray app with Connect, Disconnect
  and Paste Link, running the app core in packet mode on a Wintun adapter; all traffic through it
  except the relay and the local network. Cross-built and unit-tested on Linux; not yet run on
  Windows.
- **Router: UDP stops using a dead tunnel in seconds** (found on a real Mango 2). A silent outage
  took the UDP tunnel 42 s to notice; it now PINGs every 5 s on the router and closes a carrier
  10 s after an unanswered PING (lab: down at 16 s). Phones keep the relay's ping interval but
  get the same fast close. After a login page, an uplink rests 5 s instead of 15 between tries.

## 0.8.6 (2026-12-12)

- **Router: Log In works on GL.iNet routers** (found on a real Mango 2). The login script stopped at
  OpenWrt's network.sh, which reads a global it never sets, so the button failed with "Can't start
  login."
- **Router: login pages that answer with a bare redirect are found** (found on a real Mango 2 with an
  airline-style page). The check looked for a body; it now goes by the answer, so the page shows
  Login Required. The client no longer exits and restarts every 30 s while no relay answers
  (behind a login page); it keeps trying and the status shows 0 carriers.
- **Router: the -home network's client starts after the upgrade** (found on a real Mango 2). Routers
  set up before 0.8.6 kept no record of the second network being on, so the init script skipped
  its client and -home traffic used the main one.
- **Router: a satellite outage is noticed in seconds** (found on a real Mango 2 with a plane-Wi-Fi
  lab). Carriers whose PINGs go unanswered stop counting and get no new streams within a few
  seconds, and close after about 10 s instead of 45; passengers' connections are refused at once
  while the link is down instead of hanging for 8 s.
- **Lab: an airline login page** (`plane-wifi.sh portal airline`, `scenario walled`): seat, last name
  and plan before anything works, sessions by MAC address that run out, a walled garden, optional DNS
  answers pointing at the page and a self-signed certificate on HTTPS.
- **Router: `<name>-home` replaces the shared network.** A second Wi-Fi network whose traffic exits
  through the home connection, with its own password, so the main network's password can be given
  out. Its name follows the main network's; it gets a new password the first time it is switched
  on, shown once. It is offered only with a home connection and stays apart from the main network.
  A second client on the profile's own relay carries it (port 18083, `satmux1`). Setup names one
  network. Routers with a shared network move it to `-home` on upgrade, or switch it off without a
  home connection.
- **Router: the shared network's web traffic works** (found on a real Mango 2). Its TCP goes to
  satmux on the router, which the shared network's firewall refused; DNS and UDP worked.
- **Router: Wi-Fi list shows 2.4 GHz networks before the first join.** The 2.4 GHz radio runs
  nothing until the router joins a network, so the scan only saw 5 GHz networks; it now scans on
  that radio too.
- **Router: one radio for the uplink, one for our networks.** The plane's Wi-Fi is joined on
  2.4 GHz when it is offered there (5 GHz only when it is not), and the home and shared networks run
  on the other radio at 12 dBm. Before, both radios carried our networks and the uplink shared one.
- **Router (found on a real Mango 2):** the shared network gets its own bridge, so its 2.4 and 5 GHz
  networks both work (only one did); routers set up earlier move it to
  its fixed subnet on upgrade. satmux's packet marks keep GL.iNet's own Wi-Fi mark (bit 31) instead
  of overwriting it.

## 0.8.5 (2026-12-11)

- **Router page: Wi-Fi and Accelerate VPN.** Settings has a Wi-Fi switch (off: the home and shared
  networks are off and devices connect by Ethernet; on: the shared network comes back as it was) and
  Accelerate VPN (on: UDP through the relay and GlobalProtect's UDP 4501 refused; off: both stop).
- **Lab: company VPN through the router** (`scripts/lab/vpn-lab.sh`): an OpenVPN server over TCP 443
  behind a 600 ms link, reached from a laptop behind the router. Connects in 2.5 s through satmux
  instead of 5.5 s; a page inside the office network loads in 1.2 s instead of 2.7 s.
- **Router:** the shared network has a new fixed subnet.
- **Router: UDP through the relay.** With the Rust client, UDP from the home and shared networks
  (IPsec and IKEv2, WireGuard, OpenVPN) goes through the relay on a TUN device (`satmux0`) instead of
  straight out over the cabin Wi-Fi. Without a carrier, or without the client, UDP goes direct.
  Accelerate VPN on the router page turns it off.
- **Router:** UDP 4501 (GlobalProtect's IPsec channel) is refused while Accelerate VPN is on, so
  GlobalProtect uses its TLS connection, which gets stream mode.

## 0.8.4 (2026-12-11)

- **Apps: Speed Test.** Page loads, connection setup and quality, direct and through Satmux, on
  iPhone (main screen) and Mac (menu bar and Settings), the same test as the router's. It runs in
  the tunnel extension, so both sides use the same network, pages and servers; the last 10 results
  are kept.
- **Apps: Rust Engine.** With the Rust core built in (`scripts/build-apple.sh --rust`), debug builds
  have a Rust Engine switch in Advanced: the tunnel then runs on the Rust core, Fast Web on its own
  proxy. If it does not come up, the Swift engine takes over and Activity says so. Release builds
  always use the Swift engine for now.
- **Android app** (`android/`): Kotlin and Compose on the Rust app core, through a JNI layer
  (`rust/satmux-android`) that moves packets between the VpnService interface and the relay. Scan QR
  Code or Paste Link, Connect, Location (Automatic or Home), Statistics. `make android` builds a debug
  APK in Docker.
- **Apps: Location is Automatic or Home.** The region list, Choose Regions and Turn Off are gone from
  the iPhone and Mac apps, the menu bar and the Set Location shortcut. A region picked in an older
  version becomes Automatic.
- **Regions:** the offered regions are New Jersey, Frankfurt, Los Angeles, Singapore, Tokyo, Sydney,
  Dallas and London. Mumbai, Amsterdam and Honolulu are no longer offered.
- **Router: USB Wi-Fi.** A USB Wi-Fi adapter joins a second network as its own uplink (`wwan2`), next
  to the built-in Wi-Fi or the phone, and the carriers spread over both. The router page shows it as
  USB Wi-Fi with its own network list.
- **Router: page API in Rust** (`rust/satmux-routerapi`, package `satmux-routerapi`): the same
  requests and answers as `routerapi.py`, without Python. The router uses it once the package is
  installed; the speed test is still Python. USB Wi-Fi's network list now works through the API
  socket too (it showed the built-in radios' networks).
- **Starlink: following the exit point.** satmuxctl reads Starlink's published address list (once a
  day) and relays report each device's network and exit, so on Starlink flights Automatic picks the
  relay nearest the current exit. In the iPhone and Mac apps, when the exit moves, new connections go
  to the nearer relay and open ones finish on the relay they started on.
- **Router: Round Trips Saved Today** starts again at midnight (the first sample of the day added
  everything since the client started).

## 0.8.3 (2026-12-10)

- **Rust app core** (`rust/satmux-tunnel`): carriers, packet mode and the local HTTPS proxy behind a
  C interface, with `RustTunnelEngine` for the Apple apps (the same surface as the Swift engine).
  Tested against both relays from Rust and from Swift on Linux; the Mac builds the iOS library with
  `scripts/build-rust-apple.sh`. The apps do not use it yet.
- **Rust relay** (`rust/satmux-relay`): the same flags, protocol, keyring pushes, stats and pages
  as `satmux.py server`, and it passes the same tests. Half the CPU per GB and a fifth of the memory.
  Region relays get it from satmuxctl's image; if Vultr refuses the larger startup file, the region
  starts with `satmux.py`. Home relay rebuilds: `make rust-relay`, then `make relay-userdata RUST=1`.
- **Rust router client** (`rust/satmux-client`, package `satmux-client`): the same flags and status
  file as `satmux.py client`, ChaCha20 only, one thread per core. On the Mango 2 about
  60 Mbit/s for one download (Python: 22). The router uses it when installed;
  `option client 'python'` picks Python.

## 0.8.2 (2026-12-10)

- **Region relays replace themselves.** A region VM that stops answering for 3 minutes is replaced by
  a new one; after 3 in an hour satmuxctl stops and the page shows Not Responding.
- **Exit is Automatic or Home.** Devices no longer choose regions: the device sheet on the Satmux page
  has Exit (Automatic, Home) in place of Default, May Start Regions and the region list. satmuxctl
  ignores region starts and lists sent by apps; a device may still turn a region off.
- **Set Up Router** works from a laptop plugged into the router, and **Copy Router Link** copies the
  link to open there.
- **Rust core** (`rust/`): frames, the v4/v5 handshake and profiles, the same bytes as `satmux.py`;
  a probe runs it against a real relay (stream and packet mode, ChaCha20 only). Builds for the
  travel router (`make rust-router`).

## 0.8.1 (2026-12-09)

- **Router, speed test:** page loads replace download and upload. Wikipedia, BBC News, GitHub and
  Apple load both ways (the page and its first 12 scripts, stylesheets and images, 6 at a time); the
  headline is how much faster pages load, with the time saved per page. Order alternates per page.
  About 3 MB instead of 10 MB.
- **Router page:** the API stays running behind nginx, so requests no longer wait for Python to
  start (about 1.6 s on the Mango 2). Runs on OpenWrt's minimal Python and curl.
- **Router:** the key is no longer on the client's command line. ChaCha20 first (the Mango 2 has no
  AES hardware): about 30% faster through satmux. Reinstalling keeps satmux on.
- `scripts/build-router-ipk.sh` builds the router package without the OpenWrt SDK.

## 0.8.0 (2026-12-09)

- **Apps, widgets (iPhone, iPad):** a Home Screen widget (status, place, round trip, Connect or
  Disconnect without opening the app) and Lock Screen widgets (iOS 17); a Satmux control for Control
  Center (iOS 18).
- **Apps, regions with the app closed:** choosing a region that is off sets it at once; the tunnel
  runs through Home, checks for the region every 15 s (its address from 1.1.1.1 over HTTPS, past a
  cached missing name), moves to it when it answers, and sends "Tokyo is ready" or "Tokyo didn't
  start" itself.
- **Apps, Add Current Network:** reads the Wi-Fi name (Wi-Fi information entitlement on iPhone,
  CoreWLAN on the Mac), asking for location access only when the system requires it. New on the Mac.
- **Router web app** (`/satmux/` on the router, `http://satmux.router/satmux/`): first setup (Wi-Fi
  names from the serial number, the label's Wi-Fi password, router password; the router's key from
  the satmux page's Set Up Router), home and shared networks (shared: internet only, can be off),
  Wi-Fi joining with known networks, phone or USB modem as backup uplink, Devices (live rate, today's
  usage, rename, Reserve IP Address, Pause Internet), Network (router address, DHCP range), latency
  graph with carriers and time saved today, and a speed test (websites, SSH, email, loss, jitter,
  download and upload, Direct and Satmux side by side). JSON API in `routerapi.py`; the old page at
  `/cgi-bin/satmux` redirects. Two-seat bonding is no longer part of the router design.
- **Client status file:** `rtt_ms` (median carrier round trip), `opens` and `rtt_saved` (satellite
  round trips skipped since start), for the router page.
- **satmux page:** Set Up Router on each device.
- **Relay CPU:** streams on ports other than 443 are compressed at level 1 and stop compressing
  when they start with a TLS record or two chunks do not shrink (relay and client); stream download
  on an incompressible stream 25.1 -> 3.3 CPU-s/GB. `scripts/bench/relay_cpu.py` measures relay CPU
  per GB, per open and per packet.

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
