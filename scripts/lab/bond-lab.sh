#!/usr/bin/env bash
# Lab: two cabin uplinks bonded by satmux (router mode), on emulated satellite links.
#
#   scripts/lab/bond-lab.sh [--rtt 600] [--down 2500kbit] [--up 1mbit] [--mb 8]
#
# The plane gets two interfaces (eth0 on satlab, eth1 on satlab2), each a separate "seat" with its
# own netem link to the relay. Through stream mode it downloads --mb MB from the origin with the
# carriers on one uplink, then spread over both (--bind-iface), then with eth1 cut mid-download.
# Also checks transparent mode: a REDIRECTed connection reaches the origin through the relay.
set -euo pipefail
cd "$(dirname "$0")/../.."
RTT=600 DOWN=2500kbit UP=1mbit MB=8 LOSS=0.2
while [ $# -gt 0 ]; do
  case "$1" in
    --rtt) RTT="$2"; shift ;; --down) DOWN="$2"; shift ;; --up) UP="$2"; shift ;; --mb) MB="$2"; shift ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
  shift
done
HALF=$((RTT / 2))
docker build -q -t satmux-lab - >/dev/null <<'DOCKER'
FROM debian:trixie
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    python3 openssl iptables iproute2 procps curl ca-certificates >/dev/null
DOCKER
# a lab network with this subnet (made again if an older run left it with another)
labnet() {
  local cur
  cur=$(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}' "$1" 2>/dev/null || true)
  [ "$cur" = "$2" ] && return 0
  [ -z "$cur" ] || docker network rm "$1" >/dev/null
  docker network create ${3:-} --subnet "$2" "$1" >/dev/null
}
labnet satlab 198.51.100.0/25
labnet satlab2 172.32.0.0/24
labnet satfiber 203.0.113.0/24
for n in ground plane origin; do docker stop -t 1 "satlab-$n" >/dev/null 2>&1 || true; done
run() { docker run -d --rm --name "satlab-$1" --hostname "$1" --network "$3" --ip "$2" --cap-add NET_ADMIN \
          --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv4.tcp_slow_start_after_idle=0 \
          -v "$PWD:/src:ro" satmux-lab sleep infinity >/dev/null; }
run ground 198.51.100.10 satlab
docker network connect --ip 172.32.0.10 satlab2 satlab-ground
docker network connect --ip 203.0.113.2 satfiber satlab-ground
run plane 198.51.100.20 satlab
docker network connect --ip 172.32.0.20 satlab2 satlab-plane
run origin 203.0.113.10 satfiber
[ -n "${KEEP:-}" ] || trap 'docker stop -t 1 satlab-ground satlab-plane satlab-origin >/dev/null 2>&1 || true' EXIT
G() { docker exec satlab-ground bash -c "$1"; }
P() { docker exec satlab-plane bash -c "$1"; }
docker exec satlab-origin bash -c "ip route add 198.51.100.0/25 via 203.0.113.2; ip route add 172.32.0.0/24 via 203.0.113.2
  mkdir -p /www && head -c ${MB}M /dev/urandom > /www/big && cd /www && (python3 -m http.server 8080 >/dev/null 2>&1 &)"
G "echo '203.0.113.10 origin.test' >> /etc/hosts
   python3 /src/satmux.py keygen --state-dir /st --name lab --host 198.51.100.10 >/st.out 2>&1
   (python3 /src/satmux.py server --state-dir /st --keyring /st/keyring.txt --health-port 8445 \
      --geoip-url '' --no-ground-probe --allow-private >/relay.log 2>&1 &)
   for d in eth0 eth1; do tc qdisc add dev \$d root netem delay ${HALF}ms 10ms loss ${LOSS}% rate ${DOWN}; done
   for n in 198.51.100.0/25 172.32.0.0/24; do ip route change \$n dev \$(ip -o route get \${n%/*} | awk '{print \$3}') proto kernel scope link initcwnd 64 initrwnd 64 2>/dev/null || true; done"
P "for d in eth0 eth1; do tc qdisc add dev \$d root netem delay ${HALF}ms 10ms loss ${LOSS}% rate ${UP}; done"
sleep 3
PROFILE="$(G "grep -o 'satmux://[^ ]*' /st.out | head -1")"
# the relay is 198.51.100.10 on eth0's network; via eth1 the plane reaches it at the same address over a host route
P "ip route add 198.51.100.10/32 via 172.32.0.10 dev eth1 table 101; ip rule add oif eth1 table 101"
G "ip route add 172.32.0.20/32 dev eth1 2>/dev/null || true"
echo "two seats, each: RTT ${RTT} ms, loss ${LOSS}%, down ${DOWN}, up ${UP}; 4 parallel ${MB} MB downloads through stream mode"

start_client() {   # $1 = --bind-iface value ('' = default route only)
  P "pkill -f '[s]atmux.py client' || true"   # its own call: the launch line below would match too
  sleep 1
  P "cd /src && (python3 satmux.py client --profile '$PROFILE' --carriers 12 \
      --socks-port 1080 --http-port 18080 --fast-port 18081 --gh-sock '' ${1:+--bind-iface $1} --transparent-port 18082 \
      >/client.log 2>&1 &)"
  for _ in $(seq 120); do P "grep -q 'warm pool 12/12' /client.log" && return; sleep 1; done
  echo "  (client not fully warm)"
}
fetch() {   # 4 downloads at once (bonding adds up across connections, as browsing and several devices do)
  P "s=\$(date +%s.%N); for i in 1 2 3 4; do curl -s -o /dev/null --max-time 300 --retry 3 --retry-all-errors \
       --socks5-hostname 127.0.0.1:1080 http://origin.test:8080/big?\$RANDOM\$i & done; wait; echo \$(date +%s.%N) \$s"
}
report() { python3 -c "import sys; e,s=map(float,sys.argv[2].split()); t=e-s; print(f'  {sys.argv[1]:<34} 4 x ${MB} MB in {t:6.1f} s = {4*${MB}*8/t:5.2f} Mbit/s')" "$1" "$2"; }

[ -n "${SETUP_ONLY:-}" ] && exit 0
start_client ""
report "one uplink (eth0)" "$(fetch)"
start_client "eth0,eth1"
P "grep -c 'uplink\\|spread' /client.log >/dev/null" || true
report "two uplinks bonded (eth0+eth1)" "$(fetch)"
P "(sleep 8; ip link set eth1 down) >/dev/null 2>&1 &"
report "two uplinks, eth1 cut after 8 s" "$(fetch)"
P "ip link set eth1 up"
P "grep -E 'uplink' /client.log | tail -3 | sed 's/^/    log: /'"
# transparent mode: redirect TCP to the origin into the client
P "iptables -t nat -A OUTPUT -p tcp -d 203.0.113.10 --dport 8080 -j REDIRECT --to-ports 18082"
out="$(P "curl -s -o /dev/null --max-time 120 -w '%{http_code} %{time_total}' http://203.0.113.10:8080/big")"
echo "  transparent (REDIRECT -> satmux): HTTP ${out% *} in ${out#* } s"
