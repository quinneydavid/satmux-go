# Security audit of the upstream protocol, and what v4 changes

Scope: `satmux.py` as forked from upstream (commit `2922ebb`), its carrier handshake, framing,
the three local entry points (SOCKS5 :1080, HTTP CONNECT :8080, ground fetch :8081) and the `gh`
Unix socket. Threat model: an on-path attacker on the cabin network or the satellite operator's
middleboxes (they already run a transparent proxy), and anyone on the internet who can reach the
relay port.

## Findings in upstream (carrier v3)

| # | Finding | Impact | v4 |
|---|---------|--------|----|
| 1 | Only the handshake is authenticated; frames after it are plaintext with no MAC. | An on-path attacker can inject frames into a live carrier: open streams to arbitrary hosts through your relay, inject data into your streams, reset them. | TLS 1.3 on every carrier. |
| 2 | Stream targets (`OPEN host:port`), plain-HTTP traffic and TLS ClientHellos (SNI) cross the cabin network in clear. | The cabin operator sees every host you visit; "zero DPI SNI" only held for the fetch gate. | Everything is inside TLS. |
| 3 | `DATA_ENC` (fetch) is a XOR keystream without a MAC. The README called it "BLAKE2b + HMAC-SHA256", but there is no HMAC. | Malleable: bit flips in the ciphertext flip the same bits in the fetched page. | Fetch rides the TLS carrier; `DATA_ENC` exists only on the legacy port. |
| 4 | The relay connects anywhere an authenticated client asks, including `127.0.0.1`, private ranges and `169.254.169.254`. | SSRF against the relay VM and its cloud metadata service (credentials on many providers). | Egress policy (PROTOCOL.md 4.1), DNS resolved once and pinned. |
| 5 | `zlib.decompress` without an output limit on frames from the peer. | A 64 KB frame can expand to ~64 MB of memory per frame: memory exhaustion of the relay (or client). | Bounded inflate, 1 MiB per frame, protocol error beyond. |
| 6 | No limits: unauthenticated connections, streams per carrier, opens per second, bytes buffered while a stream connects. | Easy memory/CPU exhaustion by any key holder, and connection exhaustion by anyone. | Limits in PROTOCOL.md 4.3. |
| 7 | No idle timeout on the relay. | Dead carriers (very common on cabin Wi-Fi) are kept forever with their streams and buffers. | Idle timeout 75 s, TCP keepalive tuned, client-side dead-carrier detection. |
| 8 | Single PSK on the command line / environment, no rotation, no revocation. | A leaked key means restarting the relay and every client at once. | Keyring with named keys, expiry, SIGHUP reload, GOAWAY on revocation. |
| 9 | Duplicate stream ids silently replaced the earlier stream. | Confused state, leaked target sockets. | Protocol error, carrier closed. |
| 10 | The server identity was proven only by the PSK MAC, with nothing tying it to the transport. | Combined with #1, an attacker could let the handshake through and then take over the carrier. | Certificate pin + cert hash bound into both MACs. |
| 11 | Default port in code was 8443 while all docs used 8444. | Confusing deployments. | 8444 everywhere. |

Not issues: handshake replay (the relay nonce is fresh per carrier), keystream reuse across
carriers (keys are per nonce), the `gh` socket (mode 0600 and TLS verified locally, end to end).

## Carrier v5: nothing to see without a key

v4 greets every TLS client with `SMX4`, presents a certificate named "satmux relay" and an ALPN
of `satmux/4`, so a scanner can tell a satmux relay from anything else in one connection. v5
removes all three: the client authenticates first (keyed, timestamped, replay-checked hello), the
relay negotiates `http/1.1`, new certificates are named `localhost`, and any client without a
valid key gets an nginx-style 404. Until `--no-v4` is set, a client that asks for ALPN `satmux/4`
still gets the v4 greeting (needed while older app builds are around); set it once every device
runs a v5 build. Profiles with `proto=5` make clients use v5. The certificate of an existing relay
keeps its old name until it is replaced, which changes the pin: every device then needs a new
profile.

## Per-relay keys (several relays)

A profile can list several relays (home, plus cloud relays per region). With `kd=1` the device
key never goes to a relay. Each relay gets `HMAC-SHA256(device key, "satmux/relay-key|" + its name)`.

- **A broken-into relay** (e.g. a short-lived cloud VM) leaks only keys that work on that one
  relay name. When the VM is gone, the name stops resolving and the keys are useless.
- **A relay can't impersonate another.** Each relay presents its own pinned certificate, so an
  attacker who redirects a name (DNS) gets a pin mismatch and the client moves on.
- **The device keys** live in `devices.txt` (mode 600) on the relay that issued them. Keep that
  relay, or wherever `derive-keyring` runs, as the trusted one.

## Pairing a new server

A new server installed with `--pair CODE@HOME` posts `{code, name, addr, port, pin}` to the home
relay (`/.well-known/satmux/pair` on its carrier port). satmuxctl gets it with its next push and
shows it on the page; the server is added only when you click Approve.

- **No secret in the request.** The code is 4 characters, good for 15 minutes and for one server
  (Approve or Decline uses it up). Guessing one gets an attacker no keys, only a request you would
  decline.
- **The home relay keeps only codes satmuxctl has open** (sent with each push, from an admin network
  only). Anything else gets the usual 404 and counts towards a ban. Requests are limited in size
  (1 KB), rate (a burst of 10, then one a second) and number (32, 4 per code), and kept in memory
  for 15 minutes.
- **The new server trusts only the key in its install command.** It accepts keyrings signed by that
  key, from the home relay's address (or `--admin-from`).
- **satmuxctl pins the server's certificate from the request** and checks it on the first push: a
  server presenting another certificate gets no keys.
- **The home relay's certificate.** The install command carries its pin when satmuxctl knows it
  (`--pair-pin`). Without it the new server trusts the first certificate it sees (trust on first
  use): an attacker on that path could swap in their own address and pin. You would then see a
  wrong address on the page; decline it.

## Automation token

`SATMUX_AUTOMATION_TOKEN` turns on `/api/automation/` on satmuxctl, for tests that pair servers
without a browser. Unset, every path under it answers 404.

- **What it can do:** create a pairing code and install command, list your servers and pairing
  requests, approve or decline a request, remove a server other than the home server.
- **What it can't do:** see or change devices, device keys, profiles, VPNs, settings or regions, or
  open the page. The state it returns holds no keys.
- **Only the bearer token.** `Authorization: Bearer <token>`, compared in constant time. Requests
  that carry the login header (`Remote-User`, or `SATMUX_UI_USER_HEADER`) are refused, and the
  token does not open the page's API.
- **Failed tries are limited:** 10 a minute from one address, then 429 for 10 minutes. Behind a
  reverse proxy that address is the proxy's, unless `SATMUX_TRUSTED_PROXIES` lists the proxy's
  network. Then it is the right-most `X-Forwarded-For` entry outside those networks. From any other
  peer the header is ignored, so a caller can't choose its address. List only your proxies:
  anything in those networks can set the address it is counted under.
- **Logged without the token:** each call's method, path, result and source address.
- **At least 32 characters.** A shorter token leaves the API off. Generate one with
  `openssl rand -hex 32` and keep it in a secret store; it comes from the environment only and the
  page shows only whether it is set.
- **An approved server gets device keys** with the next push, as with Approve on the page. Anyone
  holding the token can add a server that a pairing code reaches, so treat it like the page login,
  and unset it when the tests are done.

## API keys

API keys open `/api/v1/` and `/mcp` ([API.md](API.md)). They are created and revoked on the page
only, never with a key.

- **Only the hash is kept.** `smx_` and 32 random bytes (base32). satmuxctl stores the SHA-256 of
  each key with its name, last 4 characters, scopes, dates and last use in `api-keys.json` (mode
  0600, in the data directory). The key itself is shown once. Last use reaches the disk at most
  once a minute.
- **Only the bearer key.** `Authorization: Bearer smx_…`, hashes compared in constant time. An
  expired or revoked key gets 401. Requests that carry the login header are refused, and a key
  does not open the page or its API.
- **Scopes.** Every key can view; Devices, Your Servers, VPNs and Settings each allow their
  changes. Each call goes to the page's own handler, so it follows the same rules.
- **Never returned:** device keys, VPN keys, profiles and sign-ins, the relay signing key, other
  keys, pairing codes in lists, secret settings (not even their last characters). A device link
  holds the device's key: it comes only from Add Device and Device Link, with the Devices scope.
- **Failed tries are limited** with the automation token: 10 a minute from one address, then 429
  for 10 minutes. Behind a reverse proxy that address is the proxy's.
- **Logged without the key:** each call's key name, method, path, result and source address.
- **At most 50 keys.** Give each one only the scopes it needs and an expiry.

## VPN keys

A VPN's private and preshared keys live in two places: satmuxctl's data directory (`vpns.json`, mode
0600, next to the device keys) and the memory of the one server it runs on.

- **Only that server gets them,** in the signed push (Ed25519 by satmuxctl's key, over TLS to the
  pinned certificate, from `--admin-from` only). Pushes to other servers and to regions never carry
  them; VPNs never run on regions.
- **Never on the server's disk.** The relay passes the key to wireguard-go or amneziawg-go over the
  process's control socket (`/run/wireguard`, mode 0700) and does not log it. An OpenVPN config
  (certificates and keys inline) reaches `openvpn` through a pipe (`--config /dev/fd/N`); its username
  and password go over openvpn's management socket when it asks (`--management-query-passwords`,
  `--auth-nocache`). That Unix socket sits in a directory of mode 0700 in the service's private
  `/tmp`, holds no secret and goes with the VPN. openvpn keeps the config and sign-in in its own
  memory while it runs, as wireguard-go keeps its key. Turning a VPN off or
  removing it drops it from the next push and the server forgets it; a restart forgets everything
  until the next push.
- **Devices never see a key.** Profiles and `/vpn.json` carry names, ranges and DNS only. The page
  never gets a key, an OpenVPN username or password.
- **OpenVPN runs no scripts.** satmuxctl keeps only options from a fixed list and removes the rest
  (`up`, `down`, `script-security`, `plugin`, files, `management`…); the relay refuses a config with
  anything else, and starts openvpn with `--script-security 1` and `--route-noexec`: routes are the
  relay's, per device, as for WireGuard. openvpn runs as a child of the relay, inside its sandbox
  (`deploy/satmux.service`).
- **OpenVPN usernames and passwords** are stored like the keys (`vpns.json`, 0600) and pushed only to
  the server the VPN runs on.
- **Only the devices you tick may use a VPN.** The server checks the device's key name on every
  choice.
- **A stolen device key** reaches the VPNs shared with that device, through your server. Remove the
  device on the page: the next push revokes both.
- **Private ranges.** A VPN's ranges widen the egress policy for the devices that turned it on, and
  only once its routes are in place, so those packets go into the VPN and never onto the server's
  own network.

## Remaining limits of v4 and v5

* **The PSK is the identity.** Anyone holding a profile can use the relay. Give each device its
  own key name so it can be revoked alone.
* **Packet mode makes the relay a NAT gateway.** The egress policy still applies to packets, and
  source addresses are checked, but traffic leaves from the relay's address: run it on a VM you
  control and that is only for this.
* **The relay host behind the tunnel.** Tunnel clients reach the relay host itself only for ping
  and the stats page: the relay drops other packets to the tunnel gateway, and an `INPUT` rule
  on the tunnel interface (inserted first) drops anything else aimed at any of the host's
  addresses, so a stolen device key does not reach SSH or other services on the VM.
* **Service sandbox.** systemd keeps the relay to the TUN device, IP/unix/netlink sockets and the
  `@system-service` system calls, with a read-only system except its state directory
  (`systemd-analyze security satmux`: about 2.5, "OK"). It still starts as root for the TUN and
  NAT setup, with only `NET_ADMIN`, `NET_RAW` and `NET_BIND_SERVICE`.
* **Ground fetch decrypts on the relay** (by design: the relay does the TLS). Only the 1-RTT
  gate does that; SOCKS5, CONNECT and packet mode keep TLS end to end.
* **Per-address rate limits and bans** are coarse on planes, where every passenger shares the
  cabin's NAT address; another passenger could trip the ban with bad keys. Defaults suit a relay
  on a public port: 10 bad keys or wrong-protocol handshakes from one address within a minute ban
  it for an hour. Dropped or timed-out handshakes never count, so a flaky cabin link does not
  lock you out. `--max-auth-failures 0` disables bans; restarting the relay clears them. The PSK
  is 256-bit, so bans are about noise, not brute force.
* **TLS handshake before the rate limit on Python < 3.11.** From 3.11 the relay admits a
  connection (rate limit, connection cap) before doing any TLS work.
* **The stats page** is open to every authenticated client (and to anyone on the VM's
  loopback). It shows key names, the addresses carriers come from and traffic volumes, not
  content or destinations. Keys are one person's devices here; if you share a relay, turn it
  off for tunnel clients with `--no-stats-on-tunnel`.
* **Location lookups.** For the stats page the relay looks up its own address and the exit
  addresses clients connect from (the satellite operator's, not the device's) at an IP-location
  service, ipinfo.io by default, and times the exit-to-relay leg with a TCP connect or ping.
  `--geoip-url ''` and `--no-ground-probe` turn these off.
* **Legacy v3** (`--legacy-port`) keeps all upstream findings 1–3 and 10 for the clients that use it.
