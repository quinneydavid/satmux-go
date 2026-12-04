# Set up satmux go

Required: a Cloudflare-managed domain, a relay VM at home, satmuxctl on your network, and the app on
each device. Optional: a Vultr API key (cloud regions) and an AmneziaWG server (Home Network, Stealth
Mode).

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
- **Optional:** a [Vultr](https://www.vultr.com) API key for regions, and an AmneziaWG server at home
  (many routers and firewalls have one) for Home Network and Stealth Mode.

## Network

| Flow | Port | Rule |
|---|---|---|
| Internet → relay | TCP 8444, 993, 443 | port-forward all three to the relay's 8444 |
| satmuxctl → relay | TCP 8444 | allow from satmuxctl's address only (`--admin-from` on the relay) |
| satmuxctl → internet | TCP 443; TCP 8444 to region VMs | Cloudflare API, Vultr API, IP check; signed pushes to regions |
| Relay → internet | any | the relay's host firewall drops private ranges |
| Relay → your network | DNS/NTP to the addresses in `--dns` / `--ntp` only | nothing else on your LAN |
| Device → AmneziaWG server | UDP (your server's port) | only for Home Network and Stealth Mode |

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

On the page, type a name under **Devices** (letters, numbers, dots, dashes, underscores) and tap
**Add**. The device's QR code opens.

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

With a Vultr API key set, each device offers up to 10 regions. Open a device on the page to set:

- **Default:** where the app connects unless someone picks something else on the device (Automatic,
  Home or a region).
- **May Start Regions:** whether the device may start, turn off and choose regions.
- **Regions:** which ones the device offers. The recommended ones sit near where satellite Wi-Fi
  reaches the internet.

In the app, Location lists them with latency. Choosing one that is off asks first, starts it in about
2 minutes, and switches over when it's ready. A region turns off 15 minutes after its last device
disconnects, or right away with a swipe and **Turn Off**. A region costs about $0.007 an hour while it
runs.

## 6. Home Network and Stealth Mode

On your AmneziaWG server, create a peer for each device and export it as a file or QR code. In the
app, add it with **+** (the same menu as the Satmux profile).

- **Home Network:** LAN traffic through AmneziaWG, other traffic through satmux. On a plane where UDP
  is blocked, AmneziaWG rides inside satmux.
- **Stealth Mode:** all traffic through your AmneziaWG server, none through satmux. For networks
  that block VPNs.

## Travel router

See [router/README.md](../router/README.md).

## Where to look when something is off

- **The page's status:** Running, or why not (relay not reached, relay problem).
- **The app:** Diagnostics → Activity, newest first.
- **satmuxctl's log:** `docker logs satmuxctl`.
- **More:** [HOW-IT-WORKS.md](HOW-IT-WORKS.md), [SECURITY.md](SECURITY.md).
