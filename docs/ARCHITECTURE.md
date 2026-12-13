# Architecture

## The parts

```mermaid
flowchart LR
  subgraph travel["On the road"]
    phone["iPhone / iPad / Mac<br/>Satmux app"]
    router["Travel router<br/>(every device, no app)"]
  end

  subgraph home["Your home network"]
    relay["Home relay<br/>satmux.py on a small VM"]
    ctl["satmuxctl<br/>page, device keys, regions"]
    awg["AmneziaWG server<br/>(your router or firewall)"]
    lan["Your computers<br/>SSH, NAS, ..."]
  end

  subgraph cloud["Cloud"]
    region["Region relays<br/>Vultr VMs, on demand"]
    cf["Cloudflare DNS"]
    vultr["Vultr API"]
  end

  internet(("Internet"))

  phone == "TLS carriers<br/>8444 / 993 / 443" ==> relay
  router == "TLS carriers" ==> relay
  phone -. "or a region" .-> region
  phone -. "AmneziaWG (Home Network,<br/>Stealth Mode)" .-> awg
  relay --> internet
  region --> internet
  awg --> lan

  ctl -- "signed keyring + region list<br/>every 15 s" --> relay
  relay -- "health, exit points,<br/>device requests" --> ctl
  ctl -- "signed keyring;<br/>is anyone connected?" --> region
  ctl -- "start / stop VMs" --> vultr
  ctl -- "home IP and region names" --> cf
```

- **Home relay.** Devices connect here by default. Traffic leaves from your home connection, with
  your IP address and country. It stores only keys derived for its own name.
- **satmuxctl.** Runs inside your network, behind your own login. It holds the device keys and
  your settings, keeps your DNS name on your home IP, and starts and stops regions. Relays do not
  connect to satmuxctl: it pushes signed updates to them and reads the reply.
- **Region relays.** The same relay on a Vultr VM, started when a device asks for one (or when your
  traffic reaches the internet far from home, with automatic regions on). Each has its own
  certificate and its own derived keys.
- **AmneziaWG.** Your existing home VPN server. The app uses it for Home Network (your LAN only) and
  Stealth Mode (everything).
- **Travel router.** Runs the same client for every device on its Wi-Fi, and can spread traffic over
  two paid seats.

### Interfaces

| From → to | Transport | Authentication | What | When |
|---|---|---|---|---|
| Device → relay | TCP 8444, then 993, then 443; TLS 1.3 | pinned certificate (SHA-256 of the DER) + PSK challenge bound to it; key derived per relay name | carriers: `FT_OPEN`/`FT_DATA*` streams, `FT_TUN_*`/`FT_IP` packets, `FT_PING` | 6 carriers (apps), kept warm |
| Device → relay, through the tunnel | HTTP to the tunnel gateway (port 8445, the first address of `--tun-net`) | the tunnel address identifies the device | `stats.json`, `regions.json`; `POST /regions/start`, `/regions/stop`, `/regions/choose` | on demand; every 5 s while a region starts |
| satmuxctl → home relay | TCP 8444, TLS 1.3, certificate pinned on first contact | Ed25519 over `satmux/keyring/1` + canonical JSON; serial in ms (strictly increasing); ≤ 600 s old; only from `--admin-from` | keyring; regions document signed separately (`satmux/regions/1`); answer: health, exit points (city, /24), device wishes | every 15 s (`SATMUX_PUSH_INTERVAL`) |
| satmuxctl → region relay | TCP 8444 to the VM's address | same signature; `--admin-from` is your home IP | keyring for the region's name; answer: carriers connected | every 15 s while it runs |
| satmuxctl → Vultr | HTTPS API | API key | create/delete instances (tags `satmux-region-<key>`, `satmux-expires-<t>`), firewall group | on request; public `/v2/regions` once a day |
| satmuxctl → Cloudflare | HTTPS API | API token (one zone, DNS edit) | A record for the home relay; `<region>.<name>` for regions | every 5 min, and on region start/stop |
| Device → AmneziaWG | UDP to the profile's `Endpoint` | AmneziaWG keys; the server accepts only the peer's own address | Home Network (home routes) or Stealth Mode (everything) | direct; inside the carriers as `FT_IP` UDP when no handshake within 10 s |

## Starting a region

```mermaid
sequenceDiagram
  autonumber
  actor you as You
  participant app as Satmux app
  participant relay as Home relay
  participant ctl as satmuxctl
  participant vultr as Vultr
  participant region as Tokyo relay

  you->>app: Location → Tokyo, Start
  app->>relay: POST /regions/start (through the tunnel,<br/>the device is known by its tunnel address)
  ctl->>relay: keyring push (every 15 s)
  relay-->>ctl: answer includes "phone wants Tokyo"
  ctl->>ctl: may this device start regions?
  ctl->>vultr: create VM (cloud-init: relay, certificate, keys)
  ctl->>region: keyring push until it answers
  ctl->>relay: region list: Tokyo on, address, pin
  app->>relay: GET /regions.json (every few seconds)
  app->>region: connect to its address (pin checked, key for its name)
  Note over app,region: Connected · Tokyo
  you->>app: Disconnect
  ctl->>region: keyring push: 0 connected
  Note over ctl,region: 15 minutes with nobody connected
  ctl->>vultr: delete VM
```

Turning a region off from the app takes the same path (`/regions/stop`) and happens at once. A
region you picked while disconnected starts the same way on Connect: the tunnel first comes up on
your home relay, then the app asks for the region.

## How traffic travels

```mermaid
flowchart LR
  subgraph device["Device"]
    apps["Apps"]
    proxy["Local HTTPS proxy<br/>(0-RTT streams)"]
    tun["Packet tunnel"]
    awgc["AmneziaWG<br/>(home routes)"]
  end

  carriers[["TLS carriers"]]
  relay["Relay"]
  web(("Websites"))
  home["AmneziaWG server<br/>at home"]
  lan["Home network"]

  apps -- "HTTPS" --> proxy
  apps -- "everything else" --> tun
  apps -- "home addresses" --> awgc
  proxy --> carriers
  tun --> carriers
  carriers --> relay
  relay -- "DNS, TCP and TLS<br/>start on the ground" --> web
  awgc -- "UDP, direct" --> home
  awgc -. "UDP blocked:<br/>carried inside satmux" .-> carriers
  relay -. "carried AmneziaWG" .-> home
  home --> lan
```

- **Websites** go as streams: the app hands the relay the destination and the first bytes in one
  go, and the relay opens the connection on the ground. A new site costs one satellite round trip
  instead of three. TLS is end to end. The relay forwards ciphertext.
- **Other traffic** (other apps, UDP) is sent as IP packets through the same carriers.
- **Home addresses** go to AmneziaWG, from the address your AmneziaWG profile gives this device.
  When UDP doesn't get through (common on planes), AmneziaWG rides inside satmux to your home's
  public address, and back to direct after a network change.
- **Stealth Mode** sends all traffic through AmneziaWG. No satmux carriers are opened.

See [HOW-IT-WORKS.md](HOW-IT-WORKS.md) for the details behind each box, [PROTOCOL.md](PROTOCOL.md)
for the wire format and [SECURITY.md](SECURITY.md) for the threat model.
