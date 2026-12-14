# satmux wire protocol

Wire protocol between the relay (`satmux.py server`) and its clients: the laptop client
(`satmux.py client`), the Swift core of the iOS/iPadOS and macOS apps (`apple/SatmuxKit`), and
any other implementation. The reference implementations are
`satmux.py` and an independent test client written from this document, `tests/wire.py`.
Byte-exact vectors (v4 and v5) are in `tests/vectors/v4.json`.

All integers are big-endian. `|` is concatenation. `HMAC` is HMAC-SHA256.

## 1. Carriers

A **carrier** is one long-lived TCP connection from the client to the relay. A client keeps
several warm (the laptop client: 12, the apps: 6). Streams and packets are spread over them so
one slow or lost carrier does not stall everything, and new streams never wait for a TCP or TLS
handshake over the satellite link.

The relay listens on TCP **8444** by default. A relay can also be reached on 443 (a router forward):
443 gets through networks that allow only web ports, but some cabins put a transparent proxy on
it. Profiles can therefore list fallback ports (1.3) that clients try in turn.

### 1.0 Carrier v5 (current)

The client speaks first, so the relay reveals nothing to anyone without a key: to them it is an
HTTPS server answering `404 Not Found`.

```
client                                         relay
  |---- TCP connect -------------------------->|
  |---- TLS 1.3 ClientHello ------------------>|     ALPN http/1.1, SNI = profile host if a name
  |<--- TLS ServerHello ... Finished ----------|     certificate: self-signed (CN=localhost), pinned
  |  check sha256(relay leaf cert DER) == pin  |     abort here on mismatch: no secret was sent
  |---- "SMX5" | 0x05 | flags | sid[16] |      |
  |     time u64 | cnonce[16] | cmac[32] ----->|     78 bytes, sent right after TLS
  |<--- smac[32] | len u16 | info JSON[len] ---|     only if cmac matched, time is fresh, no replay
  |<=== frames (section 2) ===================>|
```

* `time`: the client's Unix time in seconds. The relay accepts it within ±300 s (`--clock-skew`).
* `cnonce`: 16 random bytes per carrier. The relay remembers accepted nonces for twice the window
  and refuses a repeat (replay protection on top of TLS).
* `cmac = HMAC(psk, "satmux/5 client" | 0x05 | flags | sid | time | cnonce | cert_sha256)`
* `smac = HMAC(psk, "satmux/5 server" | cnonce | sid | cert_sha256)`
* `flags`, `sid`, `cert_sha256`, `info` and the key search are as in v4 (1.1).
* **Anything else** gets an nginx-style `HTTP/1.1 404 Not Found` and the connection closes: an
  HTTP request (after its header, at most 8 KiB or 5 s), a hello with a wrong key, a stale time, a
  replayed nonce or an unknown version. A client that sends nothing is closed after the handshake
  timeout without a byte. So a v5 client that reads `HTTP/` where `smac` should be knows it was
  refused: wrong or revoked key, or a device clock more than 5 minutes off.
* Bans (4.3): wrong keys, replays and non-satmux requests count; a valid key with a stale clock
  does not (it is refused and logged).
* The relay offers ALPN `http/1.1` and, while it accepts v4 clients, `satmux/4`. A client that
  negotiates `satmux/4` gets the v4 handshake (1.1); every other client is treated as v5.
  `--no-v4` removes `satmux/4`, and the relay then looks like a web server to everyone else.

### 1.1 Carrier v4 (relay speaks first; until `--no-v4`)

```
client                                         relay
  |---- TCP connect -------------------------->|
  |---- TLS 1.3 ClientHello (ALPN satmux/4) -->|     certificate: self-signed, pinned
  |<--- TLS ServerHello ... Finished ----------|
  |  check sha256(relay leaf cert DER) == pin  |     abort here on mismatch: no secret was sent
  |<--- "SMX4" | nonce[32] --------------------|
  |---- "SMX4" | 0x04 | flags | sid[16] | cmac>|     54 bytes
  |<--- smac[32] | len u16 | info JSON[len] ---|     only if cmac matched an active key
  |<=== frames (section 2) ===================>|
```

* `pin` = SHA-256 of the relay certificate in DER. Clients get it from the profile (1.3), never
  from the network. TLS gives confidentiality and integrity to everything after the handshake.
* `nonce`: 32 random bytes from the relay, new for every carrier.
* `flags`: bit 0 = the client intends to use packet mode; other bits 0. Informational today.
* `sid`: 16-byte **session id**, random per client run, the **same on every carrier** of that
  client. The relay groups carriers by `(key name, sid)`; packet sessions keep their address
  across reconnects through it.
* `cmac = HMAC(psk, "satmux/4 client" | nonce | 0x04 | flags | sid | cert_sha256)`
* `smac = HMAC(psk, "satmux/4 server" | nonce | sid | cert_sha256)`
* `cert_sha256` is the hash the client actually saw in TLS. Binding it into both MACs means a
  client that was given (or tricked into) a wrong certificate fails authentication instead of
  talking to an interceptor.
* The relay tries every active key in its keyring (rotation, 4.2). On no match it closes the
  connection without sending anything; the client sees EOF.
* `info` (UTF-8 JSON object), e.g.
  `{"server":"satmux/0.2.0","features":["stream","fetch","tun"],"ping_interval":15,"idle_timeout":75,"max_streams":512}`.
  `tun` is present only when the relay runs with `--tun`. Unknown fields must be ignored.
* Timeouts: the relay drops connections that have not finished TLS within 10 s, or the
  handshake within a further 10 s.

### 1.2 Carrier v3 (legacy, upstream satmux)

Only on `--legacy-port` (off by default). No TLS:

```
relay -> client: nonce[32]
client -> relay: sid[16] | HMAC(psk, "ORB-MUX-V3" | nonce | sid)
relay -> client: HMAC(psk, "ORB-MUX-V3-OK" | nonce | sid)
then frames in plaintext
```

Fetch frames (`FT_FETCH`, `FT_DATA_ENC`) carry `seq u64 | zlib(data) XOR keystream`, keystream
blocks `BLAKE2b-512(key=k, seq u64 | block u64)`, `k = HMAC(psk, "ORB-V3-C2S"|nonce|sid)` client
to relay and `"ORB-V3-S2C"` the other way. Frames are **not authenticated**: see
[SECURITY.md](SECURITY.md). Use v4.

### 1.3 Profiles

Everything a client needs, as one string (a link or a QR code):

```
satmux://<key hex>@<host>:<port>?pin=<cert sha256 hex>&name=<label>&proto=5&alt=8444
         &kd=1&relay=nl.relay.example.net:443~<pin hex>&relay=[2001:db8::9]:8444~<pin hex>
```

- **Hosts and names:** IPv6 hosts are bracketed (`[2001:db8::7]`). `name` is URL-encoded (`+` or
  `%20` for spaces).
- **`proto=5`** selects the v5 handshake. Without it clients use v4 (profiles from relays before v5).
- **`alt`** is a comma-separated list of more ports, tried on every relay of the profile. When
  carriers on the current port don't get through (no connection, a TLS failure or a pin mismatch,
  e.g. a cabin proxy on 443), clients move on to the next.
- **`relay`** (repeatable) adds relays, each `host:port~pin` with its own certificate pin.
  - At connect, a client measures a full carrier handshake to every relay of the profile (its own
    `host` first) and uses the fastest that answers. Relays whose name doesn't resolve, or that
    present another certificate, count as not answering.
  - A ground exit changes rarely (a satellite gateway handover, or Starlink moving between regions
    over hours). So clients re-check only on reconnect, after 90 s without carriers, or every
    30 minutes, and move only for a clear win (30% and at least 40 ms faster).
- **`kd=1`:** the key is a **device key**, which no relay holds. The key used with each relay is

  ```
  relay_key = HMAC-SHA256(device key, "satmux/relay-key|" + relay host)
  ```

  where the relay host is written exactly as in the profile, lower-cased, with no trailing dot. A
  relay's keyring holds only the keys derived for its own name, so a relay that is broken into
  (e.g. a cloud VM) yields nothing that works on any other relay. Without `kd`, the key is used as
  it is (profiles before 0.4).
- **`srv`** (repeatable, from satmuxctl): one of your servers, `name:port~pin~label` (the label
  percent-encoded). Keys for it are derived from its name, as for `relay`.
- **`vpn`** (repeatable, from satmuxctl): a VPN this device may use on one of your servers (3.5):

  ```
  vpn=<server name>~<vpn id>~<label, percent-encoded>~<exit: 0 or 1>~<CIDRs, comma-separated>
  vpn=home.example.com~3f9a1c2e~Office~0~198.51.100.0/24,203.0.113.128/25
  vpn=cabin.home.example.com~77b0d4aa~Cabin%20Exit~1~0.0.0.0/0,::/0
  ```

  The server name is the profile `host` (home relay) or a `srv` name. The id is 1 to 16 characters
  `[a-z0-9]`. Take two fields from the left and two from the right; the label is what is left (it may
  hold `~` once decoded). `exit=1` exactly when the CIDRs include `0.0.0.0/0` or `::/0`. The parameter
  is a snapshot taken when the link was made; `/vpn.json` (3.5) is current. Apps that do not know
  `vpn` ignore it.
- **`plan=1`** (reserved, set only by a hosted service): the Satmux regions come with a plan; apps
  then show "Included with your plan." under them. satmuxctl never sets it.

`satmux.py keygen --host <name> [--port 443] [--alt-port 8444] [--relay h:p~pin]` makes a device key.
It keeps the device key in `devices.txt` next to the keyring and prints the profile.
`satmux.py profile <name> --host ...` reprints one for a new address. A new host *name* re-derives
that relay's keyring entry, since the key is bound to the name. `satmux.py derive-keyring
--relay-name <name>` prints the keyring for another relay. Keys are 32 bytes (at least 16).

## 2. Frames

```
type u8 | stream_id u32 | length u16 | payload[length]
```

Stream id 0 is the carrier itself (control and packet frames). Streams are opened by the client,
which picks ids per carrier, starting at 1 and never reusing one on that carrier.

| type | name        | dir | payload |
|-----:|-------------|-----|---------|
| 1    | OPEN        | C→R | `host` UTF-8 `| 0x00 | port u16`; host is a name, IPv4 or IPv6 literal |
| 4    | DATA        | ↔   | raw bytes |
| 5    | DATA_ZLIB   | ↔   | zlib stream (RFC 1950) of the bytes |
| 6    | FIN         | ↔   | empty; no more data from the sender on this stream |
| 7    | RST         | ↔   | empty, or 1 reason byte (below); stream is gone |
| 8    | PING        | ↔   | ≤ 64 opaque bytes (clients send an 8-byte float64 timestamp) |
| 9    | PONG        | ↔   | the PING payload, echoed |
| 10   | FETCH       | C→R | v4: zlib of the request text (3.3) |
| 11   | DATA_ENC    | ↔   | v3 only (1.2) |
| 12   | TUN_OPEN    | C→R | stream 0, JSON object (3.4) |
| 13   | TUN_CONFIG  | R→C | stream 0, JSON object (3.4) |
| 14   | IP          | ↔   | stream 0, exactly one IPv4 packet |
| 15   | GOAWAY      | R→C | stream 0, JSON `{"reason": "..."}`; the relay closes the carrier next |

RST reasons: 1 connect failed / target closed with error, 2 refused by egress policy,
3 a limit was hit, 4 malformed OPEN, 5 unsupported.

Rules:

* A receiver decompresses `DATA_ZLIB` with an output limit (the relay: 1 MiB per frame); a frame
  that expands further is a protocol error.
* Senders use `DATA_ZLIB` only when it saves bytes; the relay and the Python client never
  compress port 443 (TLS ciphertext does not compress).
* Data for unknown or closed streams is ignored. An unknown frame type, an OPEN/FETCH with id 0 or
  an id already in use, and bad zlib data are protocol errors: the relay closes the carrier.
* There is no per-stream flow control. TCP back-pressure on the carrier is the only throttle.

## 3. Modes

### 3.1 Keepalive

Clients send PING on every carrier every `info.ping_interval` seconds (default 15) and should
drop a carrier that has been silent for about three intervals (cabin links stall without a
reset). The relay answers PING with PONG and closes carriers that sent nothing for
`info.idle_timeout` seconds (default 75). Both ends also set TCP keepalive.

The relay also sends its own PING every 30 s (`--rtt-probe-interval`) to measure the satellite
round trip for the stats page. **Clients must answer every PING with a PONG carrying the same
payload**; the relay's probes start with the bytes `00 "satmux-rtt"`.

### 3.2 Streams and 0-RTT open (SOCKS5 :1080, HTTP CONNECT :8080)

The client answers its local application at once (SOCKS5 success / `200 Connection
Established`), then sends `OPEN`, the application's first bytes (typically the TLS ClientHello)
and possibly `FIN` **in the same TCP write**. The relay registers the stream when it reads OPEN
and buffers data until its own connect to the target completes (up to `--max-pending`,
512 KiB, else `RST 3`), so nothing is lost and the satellite round trip for the open is saved.
TLS stays end to end between the application and the origin; the relay only moves bytes.

If the relay cannot connect it sends `RST` with a reason. Since the client already said
"connected", the application sees the connection close. The relay sends `FIN` when the target
closes; on `FIN` from the client it half-closes the target socket.

### 3.3 Ground fetch (1-RTT gate, :8081)

`GET http://127.0.0.1:8081/https://example.com/path` on the laptop becomes one `FETCH` frame:

```
zlib( METHOD "\n" URL "\n" header-line "\n" header-line ... )
```

The relay resolves, connects (verified TLS for https), follows up to 5 redirects, and streams back
`HTTP/1.1` status line + headers + body as DATA/DATA_ZLIB frames and a `FIN`. Errors come back
as a `502` (or `403` for the egress policy) response. Allowed methods: GET HEAD POST PUT DELETE
PATCH OPTIONS. TLS terminates **on the relay** in this mode: use it for public content only.

### 3.4 Packet mode (iOS, iPadOS, macOS apps)

For a whole-device VPN the client sends IP packets instead of streams:

1. On each carrier: `TUN_OPEN` with e.g. `{"client":"satmux-swift/0.2.0","want":["ipv4"]}`.
2. The relay answers `TUN_CONFIG`:
   `{"ipv4":"192.0.2.2","prefix":24,"gateway":"192.0.2.1","dns":["1.1.1.1","9.9.9.9"],"mtu":1380,"ipv6":null}`,
   the same address for every carrier of the session, or `{"error":"..."}` (packet mode off,
   address pool exhausted). It may carry `"stats_url": "http://192.0.2.1:8445/"`, the relay's
   stats page, reachable through the tunnel; the apps read its `stats.json` for their stats screen.
   `"exit": "203.0.113.7"` is the client's public address as the relay sees it on that carrier.
   On Starlink it changes when the plane moves to another point of presence.
3. Both sides send `IP` frames, one IPv4 packet each. The client puts a flow on the carrier its
   5-tuple hashes to (keeps a TCP flow in order); the relay does the same for replies. The flow
   hash both implementations use is `crc32(proto | min(a,b) | max(a,b))`, `a`/`b` = 4-byte
   address + 2-byte port of each end (ports only for TCP/UDP), so it is equal in both directions.
4. The relay drops packets whose source is not the session's address (anti-spoofing), whose
   destination the egress policy refuses (the gateway itself is allowed), and malformed ones.
   It forwards the rest through a Linux TUN device with NAT.
5. When a carrier's send queue is over 256 KiB, packets for it are **dropped**, like a router
   queue, so the device's TCP sees congestion instead of growing latency. Clients do the same.
6. A session keeps its address for `--tun-session-linger` (180 s) after its last carrier closes.
   If a later `TUN_CONFIG` carries a different address, the client must re-apply its settings.

The relay is IPv4-only. The apps route IPv6 into the tunnel anyway (so it cannot leak around it)
and answer IPv6 TCP SYNs locally with a RST so applications fall back to IPv4 at once.

DNS: the apps use the relay-provided servers; queries travel inside the tunnel and are resolved
from the ground, never by the cabin's intercepting resolver.

### 3.5 VPNs on your servers

A VPN is a WireGuard, AmneziaWG or OpenVPN client profile imported on the satmuxctl page, set to run
on one of your servers (never on a region). That server connects to the VPN and forwards the packets of the
devices that chose it. Devices keep their usual tunnel to the server; nothing changes on the carriers.

**From satmuxctl to the server.** Each push carries `vpns`, the list of VPNs that run on that server
(only those), and `vpns_sig`, Ed25519 by the admin key over

```
"satmux/vpns/1\n" | canonical JSON {"relay": ..., "serial": ..., "vpns": [...]}
```

(sorted keys, no spaces; same serial as the keyring). A relay that does not know VPNs ignores both;
one with a bad `vpns_sig` keeps the keyring and ignores the list. Each entry:

```json
{"id": "3f9a1c2e", "label": "Office", "type": "wireguard",
 "devices": ["phone", "work-laptop"],
 "interface": {"private_key": "<base64>", "addresses": ["198.51.100.2/32"], "dns": ["198.51.100.1"],
               "domains": ["corp.example.com"], "mtu": 1420,
               "awg": {"jc": 4, "jmin": 40, "jmax": 70, "s1": 15, "s2": 68, "h1": 1, "h2": 2, "h3": 3, "h4": 4}},
 "peer": {"public_key": "<base64>", "preshared_key": "<base64>", "endpoint": "198.51.100.7:51820",
          "allowed_ips": ["198.51.100.0/24"], "keepalive": 25}}
```

`type` is `wireguard` or `amneziawg` (then `awg` holds the AmneziaWG 1.x parameters). `mtu`,
`preshared_key` and `awg` may be missing. `devices` are keyring names: only they may use the VPN. The
server keeps the list in memory only and forgets a VPN (and its key) when a push no longer lists it.

An OpenVPN entry (`type` `openvpn`) carries the client config instead of keys:

```json
{"id": "9c41d07b", "label": "Lab", "type": "openvpn", "devices": ["phone"],
 "interface": {"dns": ["198.51.100.1"], "domains": ["corp.example.com"]},
 "peer": {"endpoint": "vpn.example.com:1194", "proto": "udp", "allowed_ips": ["198.51.100.0/24"]},
 "openvpn": {"config": "client\nremote vpn.example.com 1194\n...\n<ca>\n...\n</ca>\n",
             "username": "alice", "password": "<password>"}}
```

`config` holds only options from a fixed list (`OVPN_OPTIONS` in satmux.py, satmuxctl.py and the Rust
relay), certificates and keys inline (`<ca>`, `<cert>`, `<key>`, `<tls-auth>`, `<tls-crypt>`,
`<tls-crypt-v2>`, `<extra-certs>`, `<pkcs12>`), `auth-user-pass` without a file, TUN only, at most
32 KiB. A relay refuses an entry with any other option (scripts, plugins, files, `dev`, `management`).
`username` and `password` are there when the profile needs them. `allowed_ips` holds the profile's
`route` lines (and `0.0.0.0/0` for `redirect-gateway`) and may be empty: the server pushes the rest
when the VPN connects.

The push report gains `vpns`, per id:

```json
{"3f9a1c2e": {"state": "up", "handshake_age": 42, "rx": 18234, "tx": 9120},
 "9c41d07b": {"state": "up", "handshake_age": 3600, "rx": 5120, "tx": 4096,
              "routes": ["203.0.113.0/25", "0.0.0.0/0"], "dns": ["203.0.113.1"], "domains": []},
 "77b0d4aa": {"state": "error", "error": "amneziawg-go is not installed"}}
```

`state` is `up` (handshake in the last 180 s; OpenVPN: connected), `connecting` or `error`. For
OpenVPN, `handshake_age` counts from when it connected, and `routes`, `dns` and `domains` are what the
OpenVPN server pushed (`0.0.0.0/0` for `redirect-gateway`; `net_gateway` routes left out). They add
to the VPN's `cidrs`, `dns` and `domains` everywhere: in `/vpn.json`, on the page, and in the `vpn=`
link parameter. A report without `vpns` comes from a relay that does not run VPNs (an older one).

**Device side: the tunnel gateway.** Through the tunnel, on the gateway's stats port (`stats_url`,
port 8445), the device is known by its tunnel address:

- `GET /vpn.json`: the VPNs this device may use on this server, and its choice.

  ```json
  {"vpns": [{"id": "3f9a1c2e", "label": "Office", "exit": false, "cidrs": ["198.51.100.0/24"],
             "dns": ["198.51.100.1"], "domains": ["corp.example.com"], "state": "up"},
            {"id": "77b0d4aa", "label": "Cabin Exit", "exit": true, "cidrs": ["0.0.0.0/0", "::/0"],
             "dns": ["203.0.113.1"], "domains": [], "state": "connecting"}],
   "exit": null, "on": ["3f9a1c2e"],
   "overlaps": []}
  ```

- `POST /vpn/select` `{"exit": "<id>" | null, "on": ["<id>", ...]}`: sets the choice. A field left
  out stays as it is. `exit` must be a VPN with `exit: true`; `on` only VPNs with `exit: false`.
  Answers `200` with the same document as `/vpn.json`, `400 {"error": ...}` for an unknown id or the
  wrong kind, `403` when not through the tunnel. A server without VPNs answers `404` (older relays):
  show nothing.

The rules the server applies:

- **Exit.** With an exit chosen, all the device's packets go into that VPN; without one, they leave
  the usual way. There is no separate switch: choosing the exit is turning it on.
- **Ranges.** A VPN in `on` gets the device's packets for its `cidrs`, also private ones the egress
  policy would refuse (4.1). It is never an exit.
- **Several at once.** Longest prefix wins, across all chosen VPNs and the exit. On an equal prefix,
  the VPN listed first wins. `overlaps` lists pairs of chosen VPNs whose ranges overlap
  (`{"a", "b", "cidr_a", "cidr_b"}`); exits are left out.
- **A VPN that is down drops its packets.** They never leave the usual way instead.
- **DNS.** The device sends names under a VPN's `domains` to that VPN's `dns` (e.g. match domains),
  and uses the exit VPN's `dns` for everything while that exit is chosen. Those servers are reached
  through the VPN like any other address in its ranges.
- The choice belongs to the device (keyring name) on this server, in memory: it holds for every
  session of the device and across reconnects until the server restarts. Apps send their choice
  again after each new `TUN_CONFIG`.
- IPv4 only, like the rest of packet mode.

## 4. Relay behaviour clients can rely on

### 4.1 Egress policy

By default the relay connects (OPEN, FETCH, packets) only to globally routable unicast
addresses. A client cannot reach the relay's loopback, the cloud metadata service
(169.254.169.254) or the provider's private network. Names are resolved once and the checked
address is the one dialled (no DNS rebinding). `--allow-cidr` and `--allow-private` widen the
policy, `--deny-cidr` and `--deny-port` narrow it.

### 4.2 Keys and rotation

The relay keyring (`keyring.txt`) holds named PSKs: `<name> <hex> [expires=YYYY-MM-DD]`. Every
active key is accepted. With per-relay keys (`kd=1`) these are the keys derived for this relay's
name. The device keys sit in `devices.txt` on the relay that issued them, and only the relay
needs them to reprint profiles and derive keyrings for other relays. To rotate: add the new key (`satmux.py keygen --name new`, `SIGHUP`),
move clients to the new profile, remove the old line, `SIGHUP`. Carriers authenticated with a
removed or expired key receive `GOAWAY {"reason":"key revoked or expired"}` and are closed.
A broken keyring file is refused on reload and the old keys stay active.

### 4.3 Limits (defaults)

| limit | default | on hit |
|-------|---------|--------|
| handshakes per source address | 5/s, burst 60 | connection closed before TLS |
| bad keys per address | 30/min | address banned 120 s (a whole plane can share one NAT address) |
| unauthenticated connections | 256 | closed |
| carriers per key | 64 | closed after the handshake |
| streams per carrier | 512 | `RST 3` |
| stream opens per carrier | 100/s, burst 400 | `RST 3` |
| bytes buffered before connect | 512 KiB | `RST 3` |
| decompressed bytes per frame | 1 MiB | carrier closed |
| silent carrier | 75 s | carrier closed |

### 4.4 Stats page

The relay serves an efficiency page and its data (`/`, `/stats.json?minutes=N`, 5 to 1440) on the
health port (default `127.0.0.1:8445`), on the TUN gateway address for packet-mode clients
(`stats_url` above), and to stream-mode clients as the host name **`stats.satmux`**: an `OPEN`
to `stats.satmux` (any port) reaches the page instead of the egress policy, so
`http://stats.satmux/` works in a browser behind the laptop client. Only authenticated clients
reach it; it shows key names and the addresses carriers come from. `stats.json` has a `places`
object: the relay's location and, per client exit address, its location, the exit-to-relay round
trip (measured, or estimated from the distance) and a verdict (`good` < 25 ms, `fair` < 70 ms, `far`).
`tests/vectors/stats.json` is a sample the Swift apps decode (`RelayStats`); a test checks that a
real relay still sends every field in it.

### 4.5 Shutdown

On `SIGTERM` the relay sends `GOAWAY {"reason":"server shutting down"}` on every carrier and
exits. Clients reconnect with backoff (1 s, ×1.5, max 5–10 s).

## 5. Building a client

1. Parse the profile (1.3). Dial `host:port`, TLS 1.3, ALPN `satmux/4`, no CA validation; compare
   SHA-256 of the leaf certificate's DER with `pin` and abort on mismatch.
2. Run the handshake (1.1) with one random `sid` for all your carriers.
3. Stream mode: OPEN + first bytes in one write, DATA both ways, FIN/RST. Packet mode: TUN_OPEN,
   wait for TUN_CONFIG, then IP frames.
4. PING every `ping_interval`, drop silent carriers, reconnect with backoff, handle GOAWAY.
5. Test against a real relay: `make test` runs `tests/wire.py` (this document in ~150 lines of
   Python) against `satmux.py`; `make swift-probe-test` does the same for the Swift core. Check
   your encoder against `tests/vectors/v4.json`.
