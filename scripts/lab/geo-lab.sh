#!/usr/bin/env bash
# GEO / Starlink lab: measures new-connection and page times over an emulated satellite link,
# direct vs through satmux (packet mode = the apps today, stream mode = SOCKS 0-RTT opens).
#
#   scripts/lab/geo-lab.sh [--rtt 600] [--loss 0.5] [--down 5mbit] [--up 2mbit] [--parallel 6] [--rounds 3]
#                          [--modes "direct packet stream"] [--carriers 12] [--tuned] [--keep]
#
# --tuned applies what deploy/ground-relay.sh and the relay's --initcwnd do on a real relay
# (tcp_slow_start_after_idle=0, initial window 64) to the lab's relay. In the lab the plane is on
# the relay's own subnet, not behind its default route, so the window goes on that route here.
#
# Two containers on a private Docker network: "ground" (relay + a local HTTPS origin, the
# "internet") and "plane" (the clients). tc netem on both sides adds half the RTT each way, the
# loss and the per-seat rate. The origin lives on ground, so relay->origin is the fast fiber hop.
# Needs docker; containers are removed when done (the network "satlab" is kept for reruns).
set -euo pipefail
cd "$(dirname "$0")/../.."
KEEP=0 TUNED=0 RTT=600 LOSS=0.5 DOWN=5mbit UP=2mbit PAR=6 ROUNDS=3 CARRIERS=12 MODES="direct packet stream"
while [ $# -gt 0 ]; do
  case "$1" in
    --rtt) RTT="$2"; shift ;; --loss) LOSS="$2"; shift ;; --down) DOWN="$2"; shift ;; --up) UP="$2"; shift ;;
    --parallel) PAR="$2"; shift ;; --rounds) ROUNDS="$2"; shift ;; --carriers) CARRIERS="$2"; shift ;;
    --modes) MODES="$2"; shift ;;
    --keep) KEEP=1 ;;
    --tuned) TUNED=1 ;;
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
labnet satfiber 203.0.113.0/24
for n in ground plane origin; do docker stop -t 1 "satlab-$n" >/dev/null 2>&1 || true; done
# shellcheck disable=SC2086  # SYSCTLS holds several --sysctl options: split on purpose
run() { docker run -d --rm --name "satlab-$1" --hostname "$1" --network "$3" --ip "$2" --cap-add NET_ADMIN \
          --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 ${SYSCTLS:-} -v "$PWD:/src:ro" satmux-lab sleep infinity >/dev/null; }
# plane --(satellite: netem)-- ground (relay) --(fiber)-- origin (the "internet")
run ground 198.51.100.10 satlab
docker network connect --ip 203.0.113.2 satfiber satlab-ground
run plane 198.51.100.20 satlab
run origin 203.0.113.10 satfiber
[ "$KEEP" = 1 ] || trap 'docker stop -t 1 satlab-ground satlab-plane satlab-origin >/dev/null 2>&1 || true' EXIT
O() { docker exec satlab-origin bash -c "$1"; }
G() { docker exec satlab-ground bash -c "$1"; }
P() { docker exec satlab-plane bash -c "$1"; }

# origin: the HTTPS site, reachable from the plane only through ground (direct = routed, no relay)
O "ip route add 198.51.100.0/25 via 203.0.113.2; (python3 /src/scripts/lab/origin.py 4443 >/dev/null 2>&1 &)"
# ground: the relay and the satellite side of the link (netem on eth0 only; eth1 is fiber)
G "echo '203.0.113.10 origin.test' >> /etc/hosts
   python3 /src/satmux.py keygen --state-dir /st --name lab --host 198.51.100.10 >/st.out 2>&1
   (python3 /src/satmux.py server --state-dir /st --keyring /st/keyring.txt --health-port 8445 --tun --allow-private \
      --geoip-url '' --no-ground-probe >/relay.log 2>&1 &)
   tc qdisc add dev eth0 root netem delay ${HALF}ms 10ms loss ${LOSS}% rate ${DOWN}"
if [ "$TUNED" = 1 ]; then
  G "sysctl -qw net.ipv4.tcp_slow_start_after_idle=0 2>/dev/null || true
     ip route change 198.51.100.0/25 dev eth0 proto kernel scope link src 198.51.100.10 initcwnd 64 initrwnd 64"
fi
[ -n "${GROUND_SETUP:-}" ] && G "$GROUND_SETUP"
P "ip route add 203.0.113.10/32 via 198.51.100.10; echo '203.0.113.10 origin.test' >> /etc/hosts
   tc qdisc add dev eth0 root netem delay ${HALF}ms 10ms loss ${LOSS}% rate ${UP}"
sleep 3
PROFILE="$(G "grep -o 'satmux://[^ ]*' /st.out | head -1")"
read -r PSK PIN < <(P "cd /src && python3 -c \"import satmux,sys; p=satmux.parse_profile_uri(sys.argv[1]); e=satmux.profile_endpoints(p)[0]; print(e['psk'].hex(), p['pin'].hex())\" '$PROFILE'")
echo "relay: $([ "$TUNED" = 1 ] && echo "tuned (initcwnd 64, no slow-start after idle)" || echo "untuned")"
echo "link: RTT ${RTT} ms, loss ${LOSS}%, down ${DOWN}, up ${UP}; ${PAR} parallel new connections x ${ROUNDS} rounds"

measure() {   # $1 label, $2 curl options, $3 url
  P "for r in \$(seq $ROUNDS); do for i in \$(seq $PAR); do
       curl -sk --max-time 60 $2 -o /dev/null -w '%{http_code} %{time_appconnect} %{time_total}\n' '$3?r=\$r&i=\$i' &
     done; wait; done" > "/tmp/satlab-$1.txt" || true
  python3 - "$1" "/tmp/satlab-$1.txt" <<'PY'
import statistics, sys
rows = [l.split() for l in open(sys.argv[2]) if l.strip()]
ok = [(float(r[1]), float(r[2])) for r in rows if r[0] == "200"]
def q(v, p): v = sorted(v); return v[min(len(v) - 1, int(round(p * (len(v) - 1))))]
if not ok:
    print(f"  {sys.argv[1]:<8} all failed"); sys.exit()
hs, tot = [r[0] for r in ok], [r[1] for r in ok]
print(f"  {sys.argv[1]:<8} TLS ready  median {statistics.median(hs):5.2f}s  p90 {q(hs, .9):5.2f}s   "
      f"page done  median {statistics.median(tot):5.2f}s  p90 {q(tot, .9):5.2f}s   ({len(ok)}/{len(rows)} ok)")
PY
}

for m in $MODES; do
  case "$m" in
    direct) measure direct "" "https://203.0.113.10:4443/page" ;;
    packet)
      P "(cd /src && python3 scripts/lab/tun_client.py --host 198.51.100.10 --psk-hex $PSK --pin $PIN \
          --carriers $CARRIERS --route 203.0.113.10/32 >/tun.log 2>&1 &)"
      for _ in $(seq 60); do P "grep -q 'tun-client:' /tun.log" && break; sleep 1; done
      sleep 2
      measure packet "" "https://203.0.113.10:4443/page"
      P "pkill -f '[t]un_client.py' || true; ip route add 203.0.113.10/32 via 198.51.100.10 2>/dev/null || true" ;;
    stream)
      P "(cd /src && python3 satmux.py client --profile '$PROFILE' --carriers $CARRIERS --socks-port 1080 \
          --http-port 18080 --fast-port 18081 --gh-sock '' >/client.log 2>&1 &)"
      for _ in $(seq 90); do P "grep -q 'warm pool ${CARRIERS}/${CARRIERS}' /client.log" && break; sleep 1; done
      measure stream "--socks5-hostname 127.0.0.1:1080" "https://origin.test:4443/page"
      P "pkill -f '[s]atmux.py client' || true" ;;
  esac
done
