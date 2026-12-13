# Performance: why satmux go is fast on satellite links

GEO in-flight Wi-Fi (Inmarsat GX, Viasat, Panasonic Ku, SITA) has plenty of bandwidth for browsing
and a round-trip time of roughly 550–700 ms, plus loss on the cabin Wi-Fi and middleboxes on the
common ports. Page load time is limited by round trips and by how TCP reacts to loss, not by the
link rate.

Numbers marked *lab* come from `scripts/lab/geo-lab.sh`: relay, client and an HTTPS origin in
containers, the client's link shaped with netem to 600 ms RTT, 0.5 % loss, 5 Mbit down / 2 Mbit up.

## 1. Round trips to the first byte

A new HTTPS request, TLS 1.3, cold DNS:

| Phase | Direct | Packet mode | Stream mode | Fetch mode (laptop client, opt-in) |
|---|---|---|---|---|
| DNS | 1 RTT (cabin resolver, often intercepted) | 1 RTT, through the tunnel to 1.1.1.1 / 9.9.9.9 | on the ground | on the ground |
| TCP | 1 RTT | 1 RTT (end to end) | on the ground | on the ground |
| TLS 1.3 | 1 RTT | 1 RTT | 1 RTT (ClientHello rides with the open) | on the ground |
| HTTP request → first byte | 1 RTT | 1 RTT | 1 RTT | 1 RTT (whole response) |
| **Satellite round trips** | **4** | **4** | **2** | **1** |
| **Total at 600 ms** | **~2.4 s** | **~2.4 s** | **~1.2 s** | **~0.6 s** |

*Lab*, 6 parallel new connections per page (DNS not counted, which favours direct): direct 2.90 s,
packet mode 2.95 s, stream mode 1.66 s.

**Stream mode** is what the apps' Local HTTPS Proxy and the router's transparent mode use. The app's
`CONNECT host:443` is answered locally at once. The app's first write (its TLS ClientHello) is sent
in the same burst as the open:

```text
FT_OPEN   sid=7  "example.com\0" + u16 443
FT_DATA   sid=7  <ClientHello, 517 bytes>
```

The relay resolves `example.com`, connects (ground RTT ~1–20 ms), writes the ClientHello and streams
the ServerHello back. TLS is end to end. The relay forwards the ciphertext.

**Fetch mode** (laptop client only, `:8081`, `FT_FETCH`), for scripts and tools such as
`curl http://127.0.0.1:8081/https://example.com/`: the request text goes up zlib-compressed,
the relay does DNS, verified TLS and redirects on the ground and streams back the compressed
response. The exchange takes one satellite RTT. The relay sees the plaintext, so fetch mode is
opt-in.

## 2. Warm carriers

Carriers are long-lived TCP + TLS 1.3 connections to the relay (6 in the apps, 12 by default in the
laptop client), opened at connect time and kept warm:

- No per-request connection setup to the relay: the 2–3 RTT cost of TCP + TLS + the PSK challenge
  is paid once.
- Congestion windows stay open between requests. The relay sets `net.ipv4.tcp_slow_start_after_idle
  = 0`. Without it Linux resets the window after one RTO of idle, and each burst after a pause
  starts in slow start again (~1 s extra on a 600 ms link).
- Liveness: TCP keepalive 30 s / 10 s × 6, application pings (the relay also measures per-carrier
  RTT with `FT_PING`), relay-side idle close after 75 s, client-side close after 3 silent ping
  intervals. A dead carrier is replaced in the background. Its streams are reset, and apps retry
  immediately.

**Scheduling.** New streams go to the least loaded carrier: carriers are ranked by a load bucket
(< 4 KB, < 64 KB, more queued), then by opens in flight, then by queued bytes. A busy download does
not delay the next page's opens. Packet-mode flows are pinned: `crc32(proto | min(a,b) | max(a,b))`
over address + port, identical in both directions. A TCP flow's packets stay on one carrier and
arrive in order.

## 3. Loss: BBR instead of loss-based congestion control

Reno/CUBIC treat every loss as congestion. Their steady-state throughput is bounded by the Mathis
relation, `rate ≈ MSS / RTT × 1.22 / √p`:

| MSS | RTT | loss p | Reno/CUBIC bound |
|---|---|---|---|
| 1280 B | 600 ms | 0.5 % | ~0.29 Mbit/s per flow |
| 1280 B | 600 ms | 0.1 % | ~0.66 Mbit/s per flow |

Cabin Wi-Fi loss is mostly random, not congestion. The relay's and the client's carrier sockets use
**BBR** (`TCP_CONGESTION=bbr`, `net.ipv4.tcp_congestion_control = bbr`, `default_qdisc = fq`),
which paces to the measured bottleneck rate and RTT and does not halve on random loss. Carriers set
`TCP_MAXSEG 1280` so a segment fits cabin paths with tunnelling overhead without fragmenting.

## 4. Starting windows and buffers

**Initial window.** The relay raises the initial congestion and receive window on its default route
to 64 segments (`ip route change … initcwnd 64 initrwnd 64`, re-applied every 10 minutes because
DHCP renewals rewrite the route). With the Linux default of 10, an 80 KB response needs 10 → 20 →
40 → 80 segments (three extra RTTs). With 64 it is sent in one flight. *Lab*: stream-mode page loads
2.18 s → 1.66 s.

**Buffers.** The bandwidth-delay product at 5 Mbit and 600 ms is ~375 KB. Setting `SO_RCVBUF` /
`SO_SNDBUF` explicitly switches off Linux buffer autotuning and is capped by `net.core.rmem_max`
(208 KB by default), which held a single long transfer well under 1 Mbit. satmux leaves them to
autotuning, bounded by `tcp_rmem` / `tcp_wmem`, and raises `rmem_max`/`wmem_max` to 4 MB.
*Lab*: `git clone` of 20 MB through stream mode, 196 s → 49 s.

## 5. Ports and middleboxes

Many GEO cabins run a transparent split-TCP proxy on `:443` that accepts connections and drops them
under load, and intercept `:53`. A completed handshake on `:443` does not mean later traffic on it
will pass.

- Carriers dial **8444**, then **993** (IMAPS: TLS from the first byte, kept open on business
  tiers, not handled by web proxies), then **443** for networks that allow no other port. A port
  whose carriers never complete the handshake is skipped for the next attempts.
- The relay looks like a web server to anyone without a key: an unauthenticated connection gets a
  plain nginx-style 404.
- DNS never uses the cabin resolver: streams resolve on the relay, and packet mode's DNS queries
  go through the tunnel to the resolvers the relay hands out (`--tun-dns`, default 1.1.1.1 and
  9.9.9.9).

## 6. Compression

`FT_DATA_ZLIB` frames carry zlib-compressed stream data. Streams to port 443 are sent raw. Other
streams start at level 1 and stop compressing for good when the first chunk is a TLS record
(`0x14`-`0x17`, then `0x03`) or when two chunks do not shrink: SSH, IMAPS, HTTPS on other ports and
already-compressed data cost no zlib time. Fetch requests and responses use level 6. The Statistics
screen reports bytes before and after compression from the relay's counters.

## 7. TCP, UDP and QUIC

All traffic between device and relay uses the carriers (TCP). Inside them:

| Traffic | Carried as | Notes |
|---|---|---|
| HTTPS via the system proxy (Safari, URLSession, most apps) | streams | 1 satellite RTT saved on DNS, 1 on TCP; the app's TCP terminates at the local proxy |
| Other TCP (SSH, mail, apps that ignore the proxy) | IP packets (`FT_IP`) | end-to-end TCP inside a carrier's TCP |
| UDP (DNS, calls, games, QUIC) | IP packets | passes networks that block or throttle UDP |
| Home network (AmneziaWG) | UDP direct to home, or `FT_IP` UDP datagrams to home's public address | moves inside satmux when no handshake gets through within 10 s; back to direct after a network change |

**Why TCP carriers, not UDP.** Cabin networks often block or deprioritise UDP. TCP on 8444/993
passes on almost all of them. A TCP carrier also lets the relay's BBR own the lossy hop, and
streams then need no handshakes of their own.

**TCP inside TCP.** In packet mode an app's TCP runs inside a carrier's TCP, so a loss on the
satellite hop can be recovered by both: the carrier retransmits, and if that takes longer than the
inner RTO the inner connection retransmits too and shrinks its window ("TCP meltdown"). satmux
keeps this small with several carriers (one stalled carrier holds back only its own flows), flow
pinning (no reordering), BBR on the carriers (fewer and shorter recoveries), and by sending web
traffic as streams, where the app's TCP never crosses the satellite.

**QUIC.** HTTP/3 is UDP and cannot use streams. Safari does not use QUIC through a configured
proxy, so it uses streams. Other apps' QUIC is sent as packets and works, without the round-trip
savings. The travel router rejects UDP/443 so every browser on its Wi-Fi falls back to
TCP immediately (0.13 s in the router lab) and gets streams.

## 8. Several uplinks

The laptop client and the router spread carriers over several interfaces (`--bind-iface
wlan0,wlan1`), for example two seats' cabin Wi-Fi. One connection uses one carrier: a single
download is not faster, parallel transfers are. *Lab* (`bond-lab.sh`, two 2.5 Mbit seats):
4 parallel downloads 64 s → 32 s. An uplink that goes down has its carriers closed within a second,
so apps retry on the other at once.

## 9. Distance after the satellite

Traffic enters the internet at the operator's ground station (GX: often the Netherlands; Viasat:
North America; Pacific GEO flights: Hawaii). Each exchange also includes the ground path from there
to the relay and the origin. The relay records where carriers arrive from (city level) and the round trip; with
automatic regions, satmuxctl starts the region nearest that exit when it is at least 2000 km closer
than home. On Starlink the exit is placed at the PoP city from Starlink's geofeed, and a PoP change
starts the region nearest the new one. A region that nobody uses for 15 minutes is stopped.

## 10. Measured

| Test (lab unless noted) | Without | With |
|---|---|---|
| Page, 6 parallel new HTTPS connections, 600 ms / 0.5 % / 5–2 Mbit | 2.90 s direct | 1.66 s stream mode |
| Same, before `initcwnd 64` | — | 2.18 s |
| `git clone` 20 MB through stream mode | 196 s (fixed 2 MB buffers) | 49 s (autotuning) |
| 4 parallel downloads, two 2.5 Mbit seats | 64 s, one seat | 32 s, both seats |
| Router: QUIC fallback to TCP | — | 0.13 s |
| Upstream, Inmarsat GX in flight (Th0rgal/satmux) | 19.13 s, 3 of 6 failed | 5.35 s, 0 failed |

Reproduce (Docker, root): `bash scripts/lab/geo-lab.sh --rtt 600 --loss 0.5 --down 5mbit --up 2mbit`,
`bash scripts/lab/bond-lab.sh`, `bash scripts/lab/ssh-lab.sh`.

## 11. Relay CPU

`scripts/bench/relay_cpu.py` runs a relay, the satmux client and a local origin on one machine and
reads the relay's CPU time from `/proc/<pid>/stat` around each workload: 8 parallel stream
downloads, 1,000 small stream opens, and UDP packets of 1,200 bytes over a carrier to the loopback
backend (which also computes the echo's checksums in Python, so packet figures are an upper bound).
4 vCPU VM, Python 3.12:

| | Before | Level 1, stop on TLS or 2 misses | With uvloop |
|---|---|---|---|
| Stream download (non-443 port, incompressible) | 25.1 CPU-s/GB, 316 Mbit/s | 3.3 CPU-s/GB, 1,790 Mbit/s | 24.0 CPU-s/GB (before the change) |
| Stream open | 0.74 ms | 0.81 ms | 0.45 ms |
| Packet mode | 24.7 µs/packet, 20,000 pps | 27.1 µs/packet | 22.5 µs/packet |

Port-443 streams were already sent raw, so the stream gain applies to encrypted traffic on other
ports. Packet mode (the apps) is Python's per-packet cost; profiling shows no single hot spot left
in it.

Rust relay (`rust/satmux-relay`), same 4 vCPU VM (`scripts/bench/relay_cpu.py --gb 1`, median of
3 runs):

| | Rust relay (before) | Rust relay (after) |
|---|---|---|
| Stream download (non-443 port, incompressible) | 2.26 CPU-s/GB, 1,959 Mbit/s | 1.83 CPU-s/GB, 1,881 Mbit/s |
| Stream open | 0.350 ms | 0.250 ms |
| Packet mode | 17.8 µs/packet (14.79 CPU-s/GB), 20,381 pps | 3.8 µs/packet (3.17 CPU-s/GB), 28,279 pps |

## Limits

- The satellite's own RTT remains: every interactive exchange pays it once.
- Packet mode does not reduce round trips. It covers every app and UDP, and uses the carrier ports.
- Low-orbit links (Starlink, ~30–60 ms) gain little from the round-trip savings. The ports, ground
  DNS and the home exit still apply.
- Per-connection throughput on a lossy link is better with BBR but still bounded by the link and the
  seat's rate limit.
