# Set up satmux go

Required: a Cloudflare-managed domain, a relay VM at home, satmuxctl on your network, and the app on
each device. Optional: a Vultr API key (cloud regions) and a WireGuard or AmneziaWG server (Your
VPNs).

## What you need

- **A domain on Cloudflare** and an API token with *Zone / DNS / Edit* on that zone only. satmuxctl
  keeps one name (for example `vpn.example.com`) on your home IP and creates names under it for
  regions.
- **A small VM at home for the relay:** Debian 13 "genericcloud" image, 1 vCPU, 512 MB to 1 GB of
  memory, 4 to 8 GB of disk, plus a second disk of 64 MB for the keys. Put it in a DMZ if your router
  has one: it needs the internet, not your LAN.
- **Port forwards** on your router: TCP 8444, 993 and 443 from the internet to the relay's port 8444.
- **Somewhere to run satmuxctl** on the same internet connection, but not on the relay. A Docker
  host or a Kubernetes cluster works. It needs a login proxy in front of its page.
- **Optional:** a [Vultr](https://www.vultr.com) API key for regions, and a WireGuard or AmneziaWG
  server at home (many routers and firewalls have one) for Your VPNs.

## Network

| Flow | Port | Rule |
|---|---|---|
| Internet → relay | TCP 8444, 993, 443 | port-forward all three to the relay's 8444 |
| satmuxctl → relay | TCP 8444 | allow from satmuxctl's address only (`--admin-from` on the relay) |
| satmuxctl → internet | TCP 443; TCP 8444 to region VMs | Cloudflare API, Vultr API, IP check; signed pushes to regions |
| Relay → internet | any | the relay's host firewall drops private ranges |
| Relay → your network | DNS/NTP to the addresses in `--dns` / `--ntp` only | nothing else on your LAN |
| Device → WireGuard/AmneziaWG server | UDP (your server's port) | only for Your VPNs |

Sizing: 1 vCPU and 512 MB are enough for a household. A region VM is Vultr's
smallest plan (1 vCPU, 1 GB, $0.007/h). satmuxctl needs ~60 MB of memory.

## 1. Run satmuxctl

```bash
git clone https://github.com/<you>/satmux-go && cd satmux-go
docker build -f deploy/satmuxctl.Dockerfile -t satmuxctl .
docker volume create satmuxctl-data
docker run --rm -v satmuxctl-data:/data alpine chown 65534 /data   # satmuxctl runs unprivileged
docker run -d --name satmuxctl --restart unless-stopped -p 8080:8080 \
  -e SATMUX_DATA=/data -v satmuxctl-data:/data satmuxctl
```

Put it behind your login proxy (Authelia, Authentik, oauth2-proxy, Pocket ID and the like). The page
answers only requests that carry the header the proxy sets after login, `Remote-User` by default
(`SATMUX_UI_USER_HEADER` changes it). Make sure the proxy strips that header from incoming requests.

Open the page. It asks you to finish setup:

| Section | Field | |
|---|---|---|
| Domain | Cloudflare API Token | the token from above |
| | Zone | `example.com` |
| | Server Name | `vpn.example.com`, the name devices dial |
| Home Relay | Address on Your Network | the relay VM, `192.0.2.20:8444` (fill in after step 2) |
| Cloud Regions | Vultr API Key | optional |
| | Regions at Once | 2 |
| | Turn Off After | 15 minutes with no device connected |
| | Longest Run | 48 hours, whatever happens |
| | Automatic Regions | start the nearest region when traffic reaches the internet far from home |

Save. satmuxctl restarts with the new settings. Keys are stored in the data volume and never shown
again. Every setting can also come from an environment variable of the same name (`CF_API_TOKEN`,
`SATMUX_DNS_ZONE`, `SATMUX_DNS_NAME`, `SATMUX_HOME_RELAY`, `VULTR_API_KEY`, `SATMUX_MAX_RELAYS`,
`SATMUX_IDLE_MINUTES`, `SATMUX_MAX_HOURS`, `SATMUX_AUTO_REGIONS`); the page's value wins.

Copy the public key under **Relay Setup** into a file, `admin.pub`. The relay will accept device keys
signed with this key only.

## 2. Build the relay VM

The relay is never patched: each version is a fresh VM from the same image, with the code in its
cloud-init file and the keys on the second disk.

```bash
make relay-userdata REF=v0.6.2 ARGS="--host vpn.example.com --public-port 8444 \
  --alt-port 993 --alt-port 443 --keys bootstrap --state-disk /dev/sdb \
  --dns 192.0.2.1 --ntp 192.0.2.1 \
  --admin-pubkey admin.pub --admin-from 192.0.2.10" > user-data.yaml
```

- `--host`: your Server Name.
- `--dns`, `--ntp`: the resolver and time server the relay may use (often your router).
- `--admin-from`: the address satmuxctl connects from (the Docker host, or your cluster's nodes).
- `--state-disk`: the second disk. A blank disk is formatted; one with keys is kept.

Boot the VM with `user-data.yaml` as its cloud-init user data and both disks attached. The first boot
installs the relay, a host firewall (inbound 8444 only, outbound to the internet only, never your
LAN), automatic updates, and switches SSH off. If setup fails, the reason is shown above the login
prompt on the VM's console.

Enter the relay's address in **Home Relay** on the page. Within 15 seconds the status at the top
reads **Running**.

Check from outside your network: `openssl s_client -connect vpn.example.com:8444 </dev/null` shows
a self-signed certificate (the relay), and a plain `curl -k https://vpn.example.com:8444/` gets an
nginx-style 404 (what anyone without a key sees). `docker logs satmuxctl` shows
`keyring: pushed N device key(s)`; a `404` there means the relay is not accepting satmuxctl (check
`--admin-pubkey` and `--admin-from`).

To upgrade, build a new file with the new `REF` and boot a new VM with the same key disk. Devices
keep working.

## 3. Add a device

On the page, click **Add Device**, type a name (for example `Work Laptop`), choose the type and
click **Add**. The device's set-up steps open.

- **On the phone itself:** tap **Open in Satmux**.
- **From another screen:** scan the QR code with the phone's camera.

The QR code contains the device's key. Close it when you're done. Each device has its own key; remove one on
the page and only that device stops working.

## 4. Install the app

Install Satmux on iPhone, iPad or Mac (TestFlight for now). Add the profile from step 3 (the app's
**+** menu: Scan QR Code, Choose from Photos, Import File, Paste) and tap **Connect**. iOS asks to
add a VPN configuration once.

On the Mac, Satmux lives in the menu bar. Settings (⌘,) has Profiles, Statistics and Diagnostics.

## 5. Regions

With a Vultr API key set, regions start by themselves near where satellite Wi-Fi reaches the
internet (`SATMUX_REGIONS`), and the page can start or stop one. Devices don't choose a region. Open a
device on the page to set its **Exit**: Automatic (the nearest relay) or Home.

A region turns off 15 minutes after its last device disconnects. It costs about $0.007 an hour while
it runs.

## 6. Your VPNs

The apps run your WireGuard and AmneziaWG VPNs next to satmux. On the VPN server, create a peer for
each device and export it as a file or QR code. In the app: **Settings** › **Add VPN…**.

- **Reaches:** the addresses that go to the VPN, filled in from its AllowedIPs and editable. The rest
  goes through satmux. Two VPNs that use the same range can't be on together.
- A VPN whose AllowedIPs carry everything is also listed under **Exit**: pick it there to send all
  traffic through it.
- Where UDP is blocked (common on planes), the VPN rides inside satmux.
- On a network that blocks satmux, the app offers to use one of these VPNs instead.
- **Your VPNs** on Home lists the VPNs that reach only some addresses, yours and your servers', each
  with its addresses and a switch. A switch turned while disconnected applies at the next connect.
- **Name:** filled in from the file name, else from the server's name (`k7xq2m9p4v.d.firewalla.example`
  is Firewalla). A VPN can't share a name with an exit (Automatic, Home, a region, one of your
  servers) or another VPN. VPNs named like one get " VPN" added once.

The Home Network profile of earlier versions becomes a VPN named Home VPN; Stealth Mode becomes that
VPN as the exit.

## More servers

Any Linux server you run can be a second relay: a machine at a friend's or family's home, or a cloud
server. Devices get a key for each server, derived for its name, like the home relay's.

1. On the page, open **Your Servers** › **Add Server**, enter a Name and click **Continue**. The
   server's name comes from it: `Parents’ House` becomes `parents-house.vpn.example.com`.

2. Copy the install command and run it on the server (Debian or Ubuntu with systemd). It looks like
   this:

   ```bash
   curl -fsSL https://github.com/quinneydavid/satmux-go/releases/download/v0.8.9/relay.sh | sudo sh -s -- \
     --pair K7XQ@vpn.example.com --relay-name parents-house.vpn.example.com --admin-key MCowBQYDK2VwAyEA... \
     --pair-pin 3f9a...
   ```

   `relay.sh` is from satmuxctl's own release. It checks that release's relay bundle against the
   SHA-256 it carries, then installs to `/opt/satmux`.

   - `--pair`: the one-time code (15 minutes, one server) and your home relay's name.
   - `--admin-key`: satmuxctl's key. The server accepts keyrings signed by it, sent from your home's
     public address (what `vpn.example.com` resolves to at install). Pass `--admin-from CIDR` for
     another address; if your home's address changes, update `--admin-from` in `/etc/default/satmux`.
   - `--pair-pin`: your home relay's certificate pin, when satmuxctl knows it. Without it the server
     trusts the first certificate it sees.
   - `--host ADDR`: the address satmuxctl should reach the server on. Without it, the address the
     home relay sees the request come from.

   The command ends once the home relay has the request, usually within a minute.

3. Back on the page, the server shows under **Your Servers** with **Approve** and **Decline**.
   Check the address, then click **Approve**. Within 15 seconds the server reads **Running**.

4. Let TCP 8444, 993 and 443 reach the relay's port 8444. At home: port forwards on the router. On a
   server with its own public address: open the three ports in its firewall and redirect 993 and 443:

   ```bash
   sudo iptables -t nat -A PREROUTING -p tcp -m multiport --dports 993,443 -j REDIRECT --to-ports 8444
   ```

Pairing needs at least one device and a home relay that devices can reach by its name.

From a git checkout instead (same arguments):

```bash
git clone https://github.com/quinneydavid/satmux-go && cd satmux-go
sudo deploy/ground-relay.sh install --pair K7XQ@vpn.example.com --relay-name parents-house.vpn.example.com \
  --admin-key MCowBQYDK2VwAyEA... --pair-pin 3f9a...
```

### Without a code

In the Add Server sheet, **Enter Address Instead** keeps the manual way:

1. Copy the **Relay Key** and install the relay:

   ```bash
   git clone https://github.com/quinneydavid/satmux-go && cd satmux-go
   sudo deploy/ground-relay.sh install --host parents-house.vpn.example.com
   sudo tee /var/lib/satmux/admin.pub    # paste the Relay Key, then Ctrl-D
   echo 'SATMUX_ARGS="--host 0.0.0.0 --tun --relay-name parents-house.vpn.example.com --admin-pubkey /var/lib/satmux/admin.pub --admin-from 198.51.100.10/32"' \
     | sudo tee /etc/default/satmux
   sudo systemctl restart satmux
   ```

   - `--relay-name`: the server's name, exactly as on the page.
   - `--admin-from`: the address satmuxctl connects from. For a server outside your network, that is
     your home's public IP.

2. Enter the Name and the **Address** satmuxctl pushes to (`203.0.113.7`, port 8444 unless you give
   another) and click **Add Server**.

As it does for regions, satmuxctl keeps the server's name on its address when the address is a public
IPv4 and the name is under your Server Name. Otherwise, point the name at the server yourself.

How pairing stays safe: [SECURITY.md](SECURITY.md#pairing-a-new-server).

## VPNs

A WireGuard, AmneziaWG or OpenVPN profile can run on one of your servers. Devices then choose it as
their exit (a profile that reaches everything), or reach its ranges whenever it is on.

1. The server needs `wireguard-go` (WireGuard), `amneziawg-go` (AmneziaWG, also WireGuard) or
   `openvpn` (OpenVPN) in its PATH. `ground-relay.sh install` tries to install `wireguard-go` and
   `openvpn` (Debian packages); for AmneziaWG, install
   [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go) yourself.
2. On the page, open **VPNs** › **Add VPN** and choose, drop or paste the `.conf` or `.ovpn` file.
   Reaches fills in from the profile. An OpenVPN profile that asks for a username and password shows
   **Username** and **Password**.
3. Pick **Runs On** and the **Devices** that may use it, then click **Add VPN**. Within 15 seconds the
   VPN reads **Connected**. Its name follows the same rule as in the apps: never an exit's or another
   VPN's.
4. Devices get the VPN in their link (`vpn=` parameter): send the link again after adding one.

**Server Needs Update** means the server runs an older relay: update it. Profiles with more than one
peer are not supported.

OpenVPN profiles:

- TUN only (`dev tap` is refused), certificates and keys inside the profile (`<ca>`, `<cert>`,
  `<key>`, `<tls-crypt>`…), no encrypted keys, no `<connection>` blocks.
- Options that run scripts (`up`, `down`, `script-security`, `plugin`…) and others the server does
  not take are removed; the sheet lists them under **Removed**.
- **Set by Server** under Reaches: the profile names no ranges, the OpenVPN server pushes them when
  it connects. The page then shows what the server reported, and devices get it in `/vpn.json` (and
  in their link the next time you send it).
- The address the OpenVPN server gives yours must not fall in the relay's tunnel network
  (`--tun-net`).
- OpenVPN runs on your server only, never in the apps. How the keys are kept: [SECURITY.md](SECURITY.md#vpn-keys).

## Automation

For tests that pair servers without a browser. Set a token in satmuxctl's environment, from your
secret store:

```bash
-e SATMUX_AUTOMATION_TOKEN="$(openssl rand -hex 32)"
```

At least 32 characters. Settings shows only whether it is set. Every call carries
`Authorization: Bearer <token>`:

| Call | Body | Answer |
|---|---|---|
| `POST /api/automation/servers/pair` | `{"label": "Cabin"}` | `{code, label, name, expires, command}` |
| `GET /api/automation/state` | | `{servers, pairing}` |
| `POST /api/automation/pairing/<id>/approve` | | `{name, push}` |
| `POST /api/automation/pairing/<id>/decline` | | `{declined}` |
| `POST /api/automation/servers/<name>/remove` | | `{removed}` |

The home server can't be removed. Anything else under `/api/automation/` answers 404, and a request
with the login header is refused. Expose only `/api/automation/` without the login proxy; keep the
rest of the page behind it. Limits: [SECURITY.md](SECURITY.md#automation-token).

Behind a reverse proxy, set `SATMUX_TRUSTED_PROXIES` to the proxy's network, for example the
ingress pod network:

```bash
-e SATMUX_TRUSTED_PROXIES="198.51.100.0/24"
```

Comma-separated CIDRs. satmuxctl then takes the caller's address from `X-Forwarded-For` for the
limit on failed tries and the log. Unset, it uses the proxy's address and ignores the header.

## API keys

Keys for scripts and assistants (REST at `/api/v1/`, MCP at `/mcp`): [API.md](API.md). Create them
on the page, under **API Keys**.

Expose `/api/v1/` and `/mcp` without the login proxy, and remove the login header there: a request
that carries `Remote-User` (or `SATMUX_UI_USER_HEADER`) is refused. Keep the rest of the page behind
the login. With Traefik:

```yaml
http:
  middlewares:
    strip-remote-user:
      headers:
        customRequestHeaders:
          Remote-User: ""    # an empty value removes the header
  routers:
    satmux-api:
      rule: Host(`control.example.com`) && (PathPrefix(`/api/v1/`) || Path(`/api/v1`) || Path(`/mcp`))
      middlewares: [strip-remote-user]
      service: satmuxctl
    satmux-page:
      rule: Host(`control.example.com`)
      middlewares: [your-login]
      service: satmuxctl
```

With nginx: `proxy_set_header Remote-User "";` in a `location` for each path, without `auth_request`.
The page shows the MCP address on its own host (`https://<control page>/mcp`).

## Travel router

See [router/README.md](../router/README.md).

## Where to look when something is off

- **The page's status:** Running, or why not (relay not reached, relay problem).
- **The app:** Diagnostics → Activity, newest first.
- **satmuxctl's log:** `docker logs satmuxctl`.
- **More:** [HOW-IT-WORKS.md](HOW-IT-WORKS.md), [SECURITY.md](SECURITY.md).
