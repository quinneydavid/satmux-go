#!/usr/bin/env bash
# Lab: a company VPN through the travel router. The "office" runs an OpenVPN server over TCP 443 (a TLS
# VPN, like an SSL VPN); the "laptop" sits behind the router and connects to it over an emulated
# satellite link, first straight through the router, then with the router's satmux redirect on.
# Prints the VPN's connect time and a page fetched from inside the office network, both ways.
#
#   scripts/lab/vpn-lab.sh [--rtt 600] [--runs 3]
#   SATMUX_LAB_CLIENT=rust/target/release/satmux-client scripts/lab/vpn-lab.sh   (the Rust client)
set -euo pipefail
cd "$(dirname "$0")/../.."
RTT=600 RUNS=3
while [ $# -gt 0 ]; do case "$1" in --rtt) RTT="$2"; shift 2;; --runs) RUNS="$2"; shift 2;; *) echo "unknown: $1" >&2; exit 2;; esac; done
HALF=$((RTT / 2))
docker build -q -t satmux-vpnlab - >/dev/null <<'DOCKER'
FROM debian:trixie
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    python3 openssl openvpn iproute2 nftables procps curl ca-certificates >/dev/null
DOCKER
# a lab network with this subnet (made again if an older run left it with another)
labnet() {
  local cur
  cur=$(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}' "$1" 2>/dev/null || true)
  [ "$cur" = "$2" ] && return 0
  [ -z "$cur" ] || docker network rm "$1" >/dev/null
  docker network create ${3:-} --subnet "$2" "$1" >/dev/null
}
net() { labnet "$1" "$2" "$3"; }
net vpnsky 172.40.0.0/24 ""
net vpnfiber 172.41.0.0/24 ""
net vpnlan 198.51.100.128/25 --internal
for n in ground router laptop office; do docker stop -t 1 "vpnlab-$n" >/dev/null 2>&1 || true; done
run() { docker run -d --rm --name "vpnlab-$1" --hostname "$1" --network "$3" --ip "$2" --cap-add NET_ADMIN \
          --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 -v "$PWD:/src:ro" satmux-vpnlab sleep infinity >/dev/null; }
run ground 172.40.0.10 vpnsky
docker network connect --ip 172.41.0.2 vpnfiber vpnlab-ground
run router 172.40.0.20 vpnsky
docker network connect --ip 198.51.100.130 vpnlan vpnlab-router
run laptop 198.51.100.178 vpnlan
run office 172.41.0.10 vpnfiber
trap 'docker stop -t 1 vpnlab-ground vpnlab-router vpnlab-laptop vpnlab-office >/dev/null 2>&1 || true' EXIT
G() { docker exec vpnlab-ground bash -c "$1"; }
R() { docker exec vpnlab-router bash -c "$1"; }
L() { docker exec vpnlab-laptop bash -c "$1"; }
O() { docker exec vpnlab-office bash -c "$1"; }

# the office: a CA, server and client certificates, OpenVPN on TCP 443, a page on its inside address
O "ip route add 172.40.0.0/24 via 172.41.0.2 && mkdir -p /v && cd /v &&
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=ca -keyout ca.key -out ca.crt 2>/dev/null &&
   for n in server client; do
     openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=\$n -keyout \$n.key -out \$n.csr 2>/dev/null
     printf 'extendedKeyUsage=%s\n' \$([ \$n = server ] && echo serverAuth || echo clientAuth) > \$n.ext
     openssl x509 -req -in \$n.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile \$n.ext -out \$n.crt 2>/dev/null
   done &&
   (openvpn --dev tun --proto tcp-server --port 443 --server 203.0.113.0 255.255.255.0 --topology subnet \
      --ca ca.crt --cert server.crt --key server.key --dh none --verb 1 --daemon --log /v/server.log) &&
   mkdir -p /www && echo office-intranet > /www/index.html && cd /www && (python3 -m http.server 8080 >/dev/null 2>&1 &)"
for f in ca.crt client.crt client.key; do O "cat /v/$f" | docker exec -i vpnlab-laptop bash -c "mkdir -p /v && cat > /v/$f"; done

# the relay on the ground, behind the satellite link
G "python3 /src/satmux.py keygen --state-dir /st --name lab --host 172.40.0.10 >/st.out 2>&1
   (python3 /src/satmux.py server --state-dir /st --keyring /st/keyring.txt --health-port 8445 --geoip-url '' \
      --no-ground-probe --allow-private >/relay.log 2>&1 &)
   tc qdisc add dev eth0 root netem delay ${HALF}ms 10ms"
# the router: the satellite link, the laptop's LAN on eth1, NAT out for traffic that goes direct
R "ip route replace default via 172.40.0.10; tc qdisc add dev eth0 root netem delay ${HALF}ms 10ms
   nft -f - <<'NFT'
table inet lab_nat {
	chain post {
		type nat hook postrouting priority srcnat; policy accept;
		oifname \"eth0\" masquerade
	}
}
NFT"
G "ip route add 198.51.100.128/25 via 172.40.0.20 2>/dev/null || true"
L "ip route replace default via 198.51.100.130"
sleep 3
PROFILE="$(G "grep -o 'satmux://[^ ]*' /st.out | head -1")"
R "cd /src && (${SATMUX_LAB_CLIENT:-python3 satmux.py} client --profile '$PROFILE' --carriers 6 --transparent-port 18082 --listen 127.0.0.1 \
     --socks-port 1080 --http-port 18080 --fast-port 18081 --gh-sock '' >/client.log 2>&1 &)"
for _ in $(seq 60); do R "grep -q 'warm pool 6/6' /client.log" && break; sleep 1; done

redirect() {   # the router package's TCP rule (init.d nft_apply), LAN = eth1; the lab's internet is 172.40-41.x
  if [ "$1" = on ]; then R "nft -f - <<'NFT'
table inet satmux_router {
	set private4 { type ipv4_addr; flags interval; elements = { 198.51.100.128/25, 127.0.0.0/8 } }
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		iifname { \"eth1\" } ip daddr != @private4 meta l4proto tcp redirect to :18082
	}
}
NFT"; else R "nft delete table inet satmux_router 2>/dev/null || true"; fi
}

# one VPN session: seconds to "Initialization Sequence Completed", then seconds for an office page over it
session() {
  L "pkill openvpn 2>/dev/null; sleep 0.3; rm -f /v/c.log
     t0=\$(date +%s.%N)
     openvpn --client --dev tun --proto tcp-client --remote 172.41.0.10 443 --nobind --ca /v/ca.crt --cert /v/client.crt \
       --key /v/client.key --verb 3 --connect-retry-max 1 --daemon --log /v/c.log
     for _ in \$(seq 600); do grep -q 'Initialization Sequence Completed' /v/c.log 2>/dev/null && break; sleep 0.05; done
     t1=\$(date +%s.%N)
     grep -q 'Initialization Sequence Completed' /v/c.log || { echo 'fail fail'; exit 0; }
     page=\$(curl -s --max-time 30 -o /dev/null -w '%{time_total}' http://203.0.113.1:8080/)
     python3 -c \"print(round(\$t1-\$t0,2), round(float('\$page'),2))\"
     pkill openvpn"
}
avg() { python3 -c "import sys; v=[float(x) for x in sys.argv[1:] if x!='fail']; print(round(sum(v)/len(v),2) if v else 'fail')" "$@"; }

echo "vpn lab: laptop -> router -> ${RTT} ms link -> relay -> office (OpenVPN over TCP 443), ${RUNS} runs each"
for mode in off on; do
  redirect "$mode"
  c=() p=()
  for _ in $(seq "$RUNS"); do read -r a b <<<"$(session)"; c+=("$a"); p+=("$b"); done
  label=$([ "$mode" = on ] && echo "through satmux" || echo "direct        ")
  echo "  $label  connect $(avg "${c[@]}") s   office page $(avg "${p[@]}") s   (runs: ${c[*]} / ${p[*]})"
  eval "C_$mode=$(avg "${c[@]}") P_$mode=$(avg "${p[@]}")"
done
streams=$(G "curl -s 127.0.0.1:8445/metrics | sed -n 's/^satmux_streams_opened //p'")
[ "${streams:-0}" -ge 1 ] && echo "  PASS  the relay opened ${streams} stream(s) for the VPN" || echo "  FAIL  no stream on the relay"
python3 -c "import sys; sys.exit(0 if '$C_on' != 'fail' and float('$C_on') < float('$C_off') else 1)" \
  && echo "  PASS  the VPN connects faster through satmux ($C_off s -> $C_on s)" || echo "  FAIL  connect $C_off s -> $C_on s"
