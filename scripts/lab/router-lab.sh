#!/usr/bin/env bash
# Lab: the travel-router path. A LAN device ("laptop") behind a router container that runs the satmux
# client in transparent mode with the router package's nft rules, over an emulated satellite link to
# the relay; the origin sits behind the relay on "fiber". Checks: LAN TCP reaches the origin through
# satmux (redirected), QUIC (UDP 443) is refused at once, private addresses are not redirected. With
# the Rust client: LAN UDP (port 4500) reaches the origin through the relay on the client's TUN device,
# and goes direct when the device is down or the client is gone. Also with the Rust client: a second
# LAN ("-home", 192.0.2.128/25) on its own client (port 18083, TUN satmux1, table 203), as the router
# package starts it for the <name>-home network.
#
#   scripts/lab/router-lab.sh [--rtt 600]
#   SATMUX_LAB_CLIENT=rust/target/release/satmux-client scripts/lab/router-lab.sh   (the Rust client)
set -euo pipefail
cd "$(dirname "$0")/../.."
RTT=600
[ "${1:-}" = --rtt ] && RTT="$2"
HALF=$((RTT / 2))
docker build -q -t satmux-routerlab - >/dev/null <<'DOCKER'
FROM debian:trixie
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    python3 openssl iproute2 nftables iptables procps curl ca-certificates netcat-openbsd >/dev/null
DOCKER
for n in satlab satfiber satlan; do docker network inspect "$n" >/dev/null 2>&1 || true; done
# a lab network with this subnet (made again if an older run left it with another)
labnet() {
  local cur
  cur=$(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}' "$1" 2>/dev/null || true)
  [ "$cur" = "$2" ] && return 0
  [ -z "$cur" ] || docker network rm "$1" >/dev/null
  docker network create ${3:-} --subnet "$2" "$1" >/dev/null
}
labnet satlab 198.51.100.0/25
labnet satfiber 203.0.113.0/24
labnet satlan 192.0.2.0/25 --internal
labnet satlab2 172.32.0.0/24
labnet satlanhome 192.0.2.128/25 --internal
for n in ground router laptop origin phone; do docker stop -t 1 "satlab-$n" >/dev/null 2>&1 || true; done
run() { docker run -d --rm --name "satlab-$1" --hostname "$1" --network "$3" --ip "$2" --cap-add NET_ADMIN \
          --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 -v "$PWD:/src:ro" satmux-routerlab sleep infinity >/dev/null; }
run ground 198.51.100.10 satlab
docker network connect --ip 203.0.113.2 satfiber satlab-ground
docker network connect --ip 172.32.0.10 satlab2 satlab-ground
run router 198.51.100.20 satlab
docker network connect --ip 192.0.2.2 satlan satlab-router
docker network connect --ip 172.32.0.20 satlab2 satlab-router   # uplink 2 (a second seat)
run laptop 192.0.2.50 satlan
run origin 203.0.113.10 satfiber
docker network connect --ip 192.0.2.130 satlanhome satlab-router
run phone 192.0.2.178 satlanhome
trap 'docker stop -t 1 satlab-ground satlab-router satlab-laptop satlab-origin satlab-phone >/dev/null 2>&1 || true' EXIT
G() { docker exec satlab-ground bash -c "$1"; }
R() { docker exec satlab-router bash -c "$1"; }
L() { docker exec satlab-laptop bash -c "$1"; }
docker exec satlab-origin bash -c "ip route add 198.51.100.0/25 via 203.0.113.2; ip route add 172.32.0.0/24 via 203.0.113.2; mkdir -p /www && echo hello-from-origin > /www/index.html
  cd /www && (python3 -m http.server 8080 >/dev/null 2>&1 &)"
# UDP echo on 4500 (IPsec NAT-T): answers with the address it saw
docker exec -d satlab-origin python3 -c "import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('', 4500))
while True:
    d, a = s.recvfrom(2048); s.sendto(b'from ' + a[0].encode(), a)"
G "python3 /src/satmux.py keygen --state-dir /st --name lab --host 198.51.100.10 >/st.out 2>&1
   (python3 /src/satmux.py server --state-dir /st --keyring /st/keyring.txt --health-port 8445 --geoip-url '' \
      --no-ground-probe --allow-private --tun >/relay.log 2>&1 &)
   tc qdisc add dev eth0 root netem delay ${HALF}ms 10ms"
# router: default route towards the "sky" (the relay side); the laptop's LAN is eth1
R "ip route replace default via 198.51.100.10; tc qdisc add dev eth0 root netem delay ${HALF}ms 10ms"
L "ip route replace default via 192.0.2.2"
docker exec satlab-phone ip route replace default via 192.0.2.130
# what fw4's wan zone does on the router: direct traffic leaves with the uplink's address
R "nft add table ip labnat; nft add chain ip labnat post '{ type nat hook postrouting priority srcnat; }'
   nft add rule ip labnat post oifname '{ \"eth0\", \"eth2\" }' masquerade"
sleep 3
PROFILE="$(G "grep -o 'satmux://[^ ]*' /st.out | head -1")"
CLIENT="${SATMUX_LAB_CLIENT:-python3 satmux.py}"
TUN=""
case "$CLIENT" in *satmux-client*) TUN=satmux0;; esac
start_client() {
  R "cd /src && ($CLIENT client --profile '$PROFILE' --carriers 6 --transparent-port 18082 --listen 127.0.0.1 \
     --socks-port 1080 --http-port 18080 --fast-port 18081 --gh-sock '' --status-file /tmp/satmux-status.json \
     ${TUN:+--tun $TUN --tun-table 202} >>/client.log 2>&1 &)"
}
start_client
for _ in $(seq 60); do R "grep -q 'warm pool 6/6' /client.log" && break; sleep 1; done
# the router package's rules: nft_apply from router/openwrt/satmux/files/etc/init.d/satmux, LAN = eth1
# (the lab's private set is its LANs: the lab's "internet" uses documentation addresses too)
LAB_PRIVATE='192.0.2.0/24, 127.0.0.0/8'
R "SATMUX_PRIVATE='$LAB_PRIVATE' sh -c '. /src/router/openwrt/satmux/files/etc/init.d/satmux; nft_apply 18082 eth1 $TUN'"
echo "router lab: laptop 192.0.2.50 -> router (satmux transparent) -> ${RTT} ms link -> relay -> origin"
out="$(L "curl -s --max-time 20 -w ' %{time_total}' http://203.0.113.10:8080/")"
case "$out" in hello-from-origin*) echo "  PASS  laptop TCP reached the origin through satmux (${out##* } s)";; *) echo "  FAIL  laptop TCP: '$out'";; esac
R "grep -q 'satmux-client' /client.log" && streams=$(G "curl -s 127.0.0.1:8445/metrics | sed -n 's/^satmux_streams_opened //p'") && \
  { [ "${streams:-0}" -ge 1 ] && echo "  PASS  the relay opened ${streams} stream(s) for it" || echo "  FAIL  no stream on the relay"; }
t0=$(date +%s.%N); L "echo x | nc -u -w 3 203.0.113.10 443 >/dev/null 2>&1; true"; t1=$(date +%s.%N)
q=$(python3 -c "print(round($t1-$t0,2))")
python3 -c "import sys; sys.exit(0 if $q < 2 else 1)" && echo "  PASS  QUIC (UDP 443) refused at once (${q} s)" || echo "  FAIL  QUIC took ${q} s"
t0=$(date +%s.%N); L "echo x | nc -u -w 3 203.0.113.10 4501 >/dev/null 2>&1; true"; t1=$(date +%s.%N)
q=$(python3 -c "print(round($t1-$t0,2))")
python3 -c "import sys; sys.exit(0 if $q < 0.5 else 1)" && echo "  PASS  GlobalProtect IPsec (UDP 4501) refused at once (${q} s)" || echo "  FAIL  UDP 4501 took ${q} s"

streams() { G "curl -s 127.0.0.1:8445/metrics | sed -n 's/^satmux_streams_opened //p'"; }
R "test -s /tmp/satmux-status.json" && echo "  PASS  status file for the router page: $(R "cat /tmp/satmux-status.json" | head -c 120)..."
before=$(streams)
# (the lab's private set: its LANs, as the redirect rule above uses)
R "SATMUX_LAN_DEVS=eth1 SATMUX_PRIVATE='$LAB_PRIVATE' sh /src/router/openwrt/satmux/files/usr/libexec/satmux/login.sh --dev eth2 --gw 172.32.0.10 1" >/dev/null
out="$(L "curl -s --max-time 10 http://203.0.113.10:8080/")"
after=$(streams)
if [ "$out" = hello-from-origin ] && [ "$before" = "$after" ]; then
  echo "  PASS  login mode: laptop web traffic left via uplink 2 directly, not through satmux (the relay opened no stream for it)"
else echo "  FAIL  login mode: out='$out' streams $before -> $after"; fi
left="$(R "sh /src/router/openwrt/satmux/files/usr/libexec/satmux/login.sh --status")"
[ -n "$left" ] && echo "  PASS  login status: ${left} s left"
R "sh /src/router/openwrt/satmux/files/usr/libexec/satmux/login.sh --stop"
L "curl -s --max-time 10 http://203.0.113.10:8080/ >/dev/null"
[ "$(streams)" -gt "$after" ] && echo "  PASS  after login mode: through satmux again" || echo "  FAIL  not back through satmux"

# the -home network (Rust client): its own client on 18083 with satmux1 / table 203
if [ -n "$TUN" ]; then
  R "cd /src && ($CLIENT client --profile '$PROFILE' --carriers 3 --transparent-port 18083 --listen 127.0.0.1 \
     --socks-port 0 --http-port 0 --status-file /tmp/satmux-status-home.json --tun satmux1 --tun-table 203 >>/client-home.log 2>&1 &)"
  for _ in $(seq 60); do R "grep -q 'warm pool 3/3' /client-home.log" && break; sleep 1; done
  for _ in $(seq 30); do R "ip route show table 203 | grep -q satmux1" && break; sleep 1; done
  R "SATMUX_PRIVATE='$LAB_PRIVATE' sh -c '. /src/router/openwrt/satmux/files/etc/init.d/satmux; nft_clear; nft_apply 18082 eth1 $TUN 1 18083 eth3 satmux1'"
  hstreams() { R "python3 -c \"import json; print(json.load(open('/tmp/satmux-status-home.json')).get('opens', 0))\"" 2>/dev/null || echo 0; }
  sleep 3
  b=$(hstreams)
  out="$(docker exec satlab-phone curl -s --max-time 20 http://203.0.113.10:8080/)"
  sleep 3
  a=$(hstreams)
  if [ "$out" = hello-from-origin ] && [ "${a:-0}" -gt "${b:-0}" ]; then
    echo "  PASS  -home network: TCP through its own client (opens $b -> $a)"
  else echo "  FAIL  -home network TCP: '$out', its client's opens $b -> $a"; R "tail -5 /client-home.log"; fi
  out="$(L "curl -s --max-time 20 http://203.0.113.10:8080/")"
  [ "$out" = hello-from-origin ] && echo "  PASS  main network: TCP still through the main client" || echo "  FAIL  main network TCP: '$out'"
  hpk() { R "python3 -c \"import json; print(json.load(open('/tmp/satmux-status-home.json')).get('udp', {}).get('packets_up', 0))\"" 2>/dev/null || echo 0; }
  b=$(hpk)
  out=$(docker exec satlab-phone python3 -c "import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('', 40600)); s.settimeout(4)
try:
    s.sendto(b'ike', ('203.0.113.10', 4500)); print(s.recvfrom(64)[0].decode())
except OSError:
    print('none')")
  sleep 3
  a=$(hpk)
  if [ "$out" = "from 203.0.113.2" ] && [ "${a:-0}" -gt "${b:-0}" ]; then
    echo "  PASS  -home network: UDP through satmux1 ($out; its packets up $b -> $a)"
  else echo "  FAIL  -home network UDP: '$out', satmux1 packets up $b -> $a"; R "ip rule; ip route show table 203"; fi
  R "pkill -f '[t]ransparent-port 18083'; sleep 1"
  R "SATMUX_PRIVATE='$LAB_PRIVATE' sh -c '. /src/router/openwrt/satmux/files/etc/init.d/satmux; nft_clear; nft_apply 18082 eth1 $TUN'"
fi

# UDP (Rust client): through the relay on the TUN device, direct without it
if [ -n "$TUN" ]; then
  udp() {  # <source port>: what the origin's echo on 4500 saw, or "none"
    L "python3 -c \"import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('', $1)); s.settimeout(4)
try:
    s.sendto(b'ike', ('203.0.113.10', 4500)); print(s.recvfrom(64)[0].decode())
except OSError:
    print('none')\""
  }
  tunpk() { G "curl -s 127.0.0.1:8445/metrics | sed -n 's/^satmux_tun_packets_up //p'"; }
  routed() { for _ in $(seq 30); do R "ip route show table 202 | grep -q $TUN" && return 0; sleep 1; done; return 1; }
  routed
  before=$(tunpk)
  out=$(udp 40500)
  after=$(tunpk)
  if [ "$out" = "from 203.0.113.2" ] && [ "${after:-0}" -gt "${before:-0}" ]; then
    echo "  PASS  laptop UDP 4500 reached the origin through the relay ($out; relay TUN packets ${before:-0} -> $after)"
  else echo "  FAIL  UDP through the relay: '$out', relay TUN packets ${before:-0} -> ${after:-0}"; R "ip route show table 202; tail -5 /client.log"; fi
  R "grep -q '\"udp\":{' /tmp/satmux-status.json" && echo "  PASS  status file: $(R "grep -o '\"udp\":{[^}]*}' /tmp/satmux-status.json")"
  # the device down (what the client does with no carrier): the running flow and new ones go direct
  R "ip link set $TUN down"
  out=$(udp 40500); out2=$(udp 40501)
  if [ "$out" = "from 198.51.100.20" ] && [ "$out2" = "from 198.51.100.20" ]; then
    echo "  PASS  device down: UDP went direct, the running flow too ($out)"
  else echo "  FAIL  device down: '$out' / '$out2'"; fi
  # the client gone: its device goes with it
  R "pkill -f '[s]atmux-client client'; sleep 1; ! ip link show $TUN >/dev/null 2>&1" && echo "  PASS  client stopped: $TUN is gone"
  out=$(udp 40502)
  [ "$out" = "from 198.51.100.20" ] && echo "  PASS  client stopped: UDP went direct ($out)" || echo "  FAIL  client stopped: '$out'"
  # back: new flows through the relay again
  start_client
  routed
  out=$(udp 40503)
  [ "$out" = "from 203.0.113.2" ] && echo "  PASS  client back: UDP through the relay again ($out)" || echo "  FAIL  client back: '$out'"
  # a silent outage (the satellite drops everything, nothing resets): the status shows it within
  # seconds and carriers close in about 15 s; they come back once the link does
  carriers() { R "python3 -c \"import json; print(json.load(open('/tmp/satmux-status.json'))['carriers'])\"" 2>/dev/null || echo -1; }
  R "nft add table inet labdrop; nft add chain inet labdrop o '{ type filter hook output priority 0; }'; nft add chain inet labdrop i '{ type filter hook input priority 0; }'; nft add rule inet labdrop o ip daddr 198.51.100.10 drop; nft add rule inet labdrop i ip saddr 198.51.100.10 drop"
  t0=$(date +%s); shown=""; gone=""
  for _ in $(seq 40); do
    n=$(carriers); el=$(( $(date +%s) - t0 ))
    [ -z "$shown" ] && [ "$n" -lt 6 ] && shown=$el
    R "grep -q 'no answer for' /client.log" && { gone=$el; break; }
    sleep 1
  done
  if [ -n "$shown" ] && [ "$shown" -le 12 ] && [ -n "$gone" ] && [ "$gone" -le 20 ]; then
    echo "  PASS  silent outage: status showed it at ${shown} s, carriers closed at ${gone} s"
  else echo "  FAIL  silent outage: status ${shown:-never}, closed ${gone:-never}"; R "tail -5 /client.log"; fi
  # the UDP tunnel notices too, and LAN UDP leaves directly instead of sitting on a dead tunnel
  for _ in $(seq 25); do R "ip link show $TUN | grep -q '[<,]UP[,>]'" || break; sleep 1; done
  udpgone=$(( $(date +%s) - t0 ))
  if ! R "ip link show $TUN | grep -q '[<,]UP[,>]'" && [ "$udpgone" -le 25 ]; then
    echo "  PASS  silent outage: $TUN down at ${udpgone} s, LAN UDP direct"
  else echo "  FAIL  silent outage: $TUN still up at ${udpgone} s"; R "tail -5 /client.log"; fi
  R "nft delete table inet labdrop"
  for _ in $(seq 30); do [ "$(carriers)" -ge 6 ] && break; sleep 1; done
  [ "$(carriers)" -ge 6 ] && echo "  PASS  after the outage: carriers back ($(carriers))" || echo "  FAIL  after the outage: carriers $(carriers)"
  # the relay gone: the client takes its device down after a few seconds, and UDP goes direct
  G "pkill -f '[s]atmux.py server'"
  for _ in $(seq 15); do R "ip link show $TUN | grep -q '[<,]UP[,>]'" || break; sleep 1; done
  out=$(udp 40503)
  if ! R "ip link show $TUN | grep -q '[<,]UP[,>]'" && [ "$out" = "from 198.51.100.20" ]; then
    echo "  PASS  relay gone: $TUN down, UDP went direct, the running flow too ($out)"
  else echo "  FAIL  relay gone: '$out'"; R "ip link show $TUN; tail -3 /client.log"; fi
fi
