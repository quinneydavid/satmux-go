#!/usr/bin/env bash
# Lab: the travel-router path. A LAN device ("laptop") behind a router container that runs the satmux
# client in transparent mode with the router package's nft rules, over an emulated satellite link to
# the relay; the origin sits behind the relay on "fiber". Checks: LAN TCP reaches the origin through
# satmux (redirected), QUIC (UDP 443) is refused at once, private addresses are not redirected.
#
#   scripts/lab/router-lab.sh [--rtt 600]
set -euo pipefail
cd "$(dirname "$0")/../.."
RTT=600
[ "${1:-}" = --rtt ] && RTT="$2"
HALF=$((RTT / 2))
docker build -q -t satmux-routerlab - >/dev/null <<'DOCKER'
FROM debian:trixie
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    python3 openssl iproute2 nftables procps curl ca-certificates netcat-openbsd >/dev/null
DOCKER
for n in satlab satfiber satlan; do docker network inspect "$n" >/dev/null 2>&1 || true; done
docker network inspect satlab >/dev/null 2>&1 || docker network create --subnet 172.30.0.0/24 satlab >/dev/null
docker network inspect satfiber >/dev/null 2>&1 || docker network create --subnet 172.31.0.0/24 satfiber >/dev/null
docker network inspect satlan >/dev/null 2>&1 || docker network create --internal --subnet 192.168.8.0/24 satlan >/dev/null
docker network inspect satlab2 >/dev/null 2>&1 || docker network create --subnet 172.32.0.0/24 satlab2 >/dev/null
for n in ground router laptop origin; do docker stop -t 1 "satlab-$n" >/dev/null 2>&1 || true; done
run() { docker run -d --rm --name "satlab-$1" --hostname "$1" --network "$3" --ip "$2" --cap-add NET_ADMIN \
          --sysctl net.ipv4.ip_forward=1 -v "$PWD:/src:ro" satmux-routerlab sleep infinity >/dev/null; }
run ground 172.30.0.10 satlab
docker network connect --ip 172.31.0.2 satfiber satlab-ground
docker network connect --ip 172.32.0.10 satlab2 satlab-ground
run router 172.30.0.20 satlab
docker network connect --ip 192.168.8.2 satlan satlab-router
docker network connect --ip 172.32.0.20 satlab2 satlab-router   # uplink 2 (a second seat)
run laptop 192.168.8.50 satlan
run origin 172.31.0.10 satfiber
trap 'docker stop -t 1 satlab-ground satlab-router satlab-laptop satlab-origin >/dev/null 2>&1 || true' EXIT
G() { docker exec satlab-ground bash -c "$1"; }
R() { docker exec satlab-router bash -c "$1"; }
L() { docker exec satlab-laptop bash -c "$1"; }
docker exec satlab-origin bash -c "ip route add 172.30.0.0/24 via 172.31.0.2; ip route add 172.32.0.0/24 via 172.31.0.2; mkdir -p /www && echo hello-from-origin > /www/index.html
  cd /www && (python3 -m http.server 8080 >/dev/null 2>&1 &)"
G "python3 /src/satmux.py keygen --state-dir /st --name lab --host 172.30.0.10 >/st.out 2>&1
   (python3 /src/satmux.py server --state-dir /st --keyring /st/keyring.txt --health-port 8445 --geoip-url '' \
      --no-ground-probe --allow-private >/relay.log 2>&1 &)
   tc qdisc add dev eth0 root netem delay ${HALF}ms 10ms"
# router: default route towards the "sky" (the relay side); the laptop's LAN is eth1
R "ip route replace default via 172.30.0.10; tc qdisc add dev eth0 root netem delay ${HALF}ms 10ms"
L "ip route replace default via 192.168.8.2"
sleep 3
PROFILE="$(G "grep -o 'satmux://[^ ]*' /st.out | head -1")"
R "cd /src && (python3 satmux.py client --profile '$PROFILE' --carriers 6 --transparent-port 18082 --listen 127.0.0.1 \
     --socks-port 1080 --http-port 18080 --fast-port 18081 --gh-sock '' --status-file /tmp/satmux-status.json >/client.log 2>&1 &)"
for _ in $(seq 60); do R "grep -q 'warm pool 6/6' /client.log" && break; sleep 1; done
# the router package's rules (router/openwrt/satmux/files/etc/init.d/satmux, nft_apply), LAN = eth1
R "nft -f - <<'NFT'
table inet satmux_router {
	set private4 { type ipv4_addr; flags interval; elements = { 10.0.0.0/8, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 127.0.0.0/8 } }
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		iifname { \"eth1\" } ip daddr != @private4 meta mark != 0x5a01 meta l4proto tcp redirect to :18082
		iifname { \"eth1\" } ip daddr != @private4 meta mark != 0x5a01 udp dport 443 reject
	}
}
NFT"
# (172.16/12 is left out of the lab's private set: the lab's "internet" addresses are 172.31.x)
echo "router lab: laptop 192.168.8.50 -> router (satmux transparent) -> ${RTT} ms link -> relay -> origin"
out="$(L "curl -s --max-time 20 -w ' %{time_total}' http://172.31.0.10:8080/")"
case "$out" in hello-from-origin*) echo "  PASS  laptop TCP reached the origin through satmux (${out##* } s)";; *) echo "  FAIL  laptop TCP: '$out'";; esac
R "grep -q 'satmux-client' /client.log" && streams=$(G "curl -s 127.0.0.1:8445/metrics | sed -n 's/^satmux_streams_opened //p'") && \
  { [ "${streams:-0}" -ge 1 ] && echo "  PASS  the relay opened ${streams} stream(s) for it" || echo "  FAIL  no stream on the relay"; }
t0=$(date +%s.%N); L "echo x | nc -u -w 3 172.31.0.10 443 >/dev/null 2>&1; true"; t1=$(date +%s.%N)
q=$(python3 -c "print(round($t1-$t0,2))")
python3 -c "import sys; sys.exit(0 if $q < 2 else 1)" && echo "  PASS  QUIC (UDP 443) refused at once (${q} s)" || echo "  FAIL  QUIC took ${q} s"

streams() { G "curl -s 127.0.0.1:8445/metrics | sed -n 's/^satmux_streams_opened //p'"; }
R "test -s /tmp/satmux-status.json" && echo "  PASS  status file for the router page: $(R "cat /tmp/satmux-status.json" | head -c 120)..."
before=$(streams)
# (the lab's "internet" is 172.31.x: leave 172.16/12 out of the private set, as the redirect rule above does)
R "SATMUX_LAN_DEVS=eth1 SATMUX_PRIVATE='10.0.0.0/8, 192.168.0.0/16, 169.254.0.0/16' sh /src/router/openwrt/satmux/files/usr/libexec/satmux/login.sh --dev eth2 --gw 172.32.0.10 1" >/dev/null
out="$(L "curl -s --max-time 10 http://172.31.0.10:8080/")"
after=$(streams)
if [ "$out" = hello-from-origin ] && [ "$before" = "$after" ]; then
  echo "  PASS  login mode: laptop web traffic left via uplink 2 directly, not through satmux (the relay opened no stream for it)"
else echo "  FAIL  login mode: out='$out' streams $before -> $after"; fi
left="$(R "sh /src/router/openwrt/satmux/files/usr/libexec/satmux/login.sh --status")"
[ -n "$left" ] && echo "  PASS  login status: ${left} s left"
R "sh /src/router/openwrt/satmux/files/usr/libexec/satmux/login.sh --stop"
L "curl -s --max-time 10 http://172.31.0.10:8080/ >/dev/null"
[ "$(streams)" -gt "$after" ] && echo "  PASS  after login mode: through satmux again" || echo "  FAIL  not back through satmux"
