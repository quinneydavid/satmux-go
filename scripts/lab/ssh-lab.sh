#!/usr/bin/env bash
# Lab: reaching a home VM over SSH from a plane, three ways, on an emulated satellite link.
#
#   scripts/lab/ssh-lab.sh [--rtt 600] [--loss 0.5] [--down 5mbit] [--up 2mbit] [--rounds 3] [--repo-mb 20]
#
#   direct   ssh straight over the satellite link (no VPN): the baseline
#   awg      WireGuard (standing in for AmneziaWG: same data path) whose UDP rides the satmux packet
#            tunnel to the home's public address, as the apps would do on a plane
#   gateway  ssh through satmux stream mode (SOCKS 0-RTT open; the relay dials the home VM), as a
#            satmux home gateway would
# Measures: a new ssh session (ssh host true), a command on an already open session (ControlMaster:
# what typing and short commands feel like), git clone of a repo of --repo-mb incompressible data, and scp of a 10 MB file.
# Containers: plane --(satellite: netem)-- ground (relay) --(fiber)-- home (sshd + git).
set -euo pipefail
cd "$(dirname "$0")/../.."
RTT=600 LOSS=0.5 DOWN=5mbit UP=2mbit ROUNDS=3 REPO_MB=20 CARRIERS=12 MODES="direct awg gateway" KEEP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --rtt) RTT="$2"; shift ;; --loss) LOSS="$2"; shift ;; --down) DOWN="$2"; shift ;; --up) UP="$2"; shift ;;
    --rounds) ROUNDS="$2"; shift ;; --repo-mb) REPO_MB="$2"; shift ;; --modes) MODES="$2"; shift ;;
    --keep) KEEP=1 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
  shift
done
HALF=$((RTT / 2))
docker build -q -t satmux-sshlab - >/dev/null <<'DOCKER'
FROM debian:trixie
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    python3 openssl iptables iproute2 procps curl ca-certificates openssh-client openssh-server git \
    netcat-openbsd wireguard-tools >/dev/null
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
for n in ground plane home origin; do docker stop -t 1 "satlab-$n" >/dev/null 2>&1 || true; done
run() { docker run -d --rm --name "satlab-$1" --hostname "$1" --network "$3" --ip "$2" --cap-add NET_ADMIN \
          --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv4.tcp_slow_start_after_idle=0 \
          -v "$PWD:/src:ro" satmux-sshlab sleep infinity >/dev/null; }
run ground 198.51.100.10 satlab
docker network connect --ip 203.0.113.2 satfiber satlab-ground
run plane 198.51.100.20 satlab
run home 203.0.113.20 satfiber
[ "$KEEP" = 1 ] || trap 'docker stop -t 1 satlab-ground satlab-plane satlab-home >/dev/null 2>&1 || true' EXIT
G() { docker exec satlab-ground bash -c "$1"; }
P() { docker exec satlab-plane bash -c "$1"; }
H() { docker exec satlab-home bash -c "$1"; }

# home: sshd, a user with the plane's key, a repo of incompressible data, the WireGuard server
P "ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519 && wg genkey > /wg.key && wg pubkey < /wg.key > /wg.pub"
H "wg genkey > /wg.key && wg pubkey < /wg.key > /wg.pub"
PLANE_SSH="$(P "cat /root/.ssh/id_ed25519.pub")" PLANE_WG="$(P "cat /wg.pub")" HOME_WG="$(H "cat /wg.pub")"
H "useradd -m dev && install -d -m 700 -o dev /home/dev/.ssh && echo '$PLANE_SSH' > /home/dev/.ssh/authorized_keys
   chown dev /home/dev/.ssh/authorized_keys && mkdir -p /run/sshd && /usr/sbin/sshd
   su dev -c 'git init -q --bare /home/dev/repo.git && git init -q /tmp/w && cd /tmp/w && git config user.email l@b && git config user.name lab
     for i in \$(seq $REPO_MB); do head -c 1M /dev/urandom > f\$i; done && git add . && git commit -qm data && git push -q /home/dev/repo.git HEAD:main'
   head -c 10M /dev/urandom > /home/dev/blob && chown dev /home/dev/blob
   ip route add 198.51.100.0/25 via 203.0.113.2
   ip link add wg0 type wireguard && wg set wg0 listen-port 51820 private-key /wg.key peer '$PLANE_WG' allowed-ips 192.0.2.2/32
   ip addr add 192.0.2.1/24 dev wg0 && ip link set wg0 mtu 1280 up"
# ground: the relay (tuned as a real one) and the satellite side of the link
G "python3 /src/satmux.py keygen --state-dir /st --name lab --host 198.51.100.10 >/st.out 2>&1
   (python3 /src/satmux.py server --state-dir /st --keyring /st/keyring.txt --health-port 8445 --tun --allow-private \
      --geoip-url '' --no-ground-probe >/relay.log 2>&1 &)
   ip route change 198.51.100.0/25 dev eth0 proto kernel scope link src 198.51.100.10 initcwnd 64 initrwnd 64
   tc qdisc add dev eth0 root netem delay ${HALF}ms 10ms loss ${LOSS}% rate ${DOWN}"
P "ip route add 203.0.113.0/24 via 198.51.100.10
   printf 'Host gw\n  HostName 203.0.113.20\n  ProxyCommand nc -X 5 -x 127.0.0.1:1080 %%h %%p\nHost *\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n  LogLevel ERROR\n  User dev\n' > /root/.ssh/config
   tc qdisc add dev eth0 root netem delay ${HALF}ms 10ms loss ${LOSS}% rate ${UP}"
sleep 3
PROFILE="$(G "grep -o 'satmux://[^ ]*' /st.out | head -1")"
read -r PSK PIN < <(P "cd /src && python3 -c \"import satmux,sys; p=satmux.parse_profile_uri(sys.argv[1]); e=satmux.profile_endpoints(p)[0]; print(e['psk'].hex(), p['pin'].hex())\" '$PROFILE'")
echo "link: RTT ${RTT} ms, loss ${LOSS}%, down ${DOWN}, up ${UP}; repo ${REPO_MB} MB, ${ROUNDS} rounds; relay tuned"

bench() {   # $1 label, $2 ssh target, $3 extra ssh options
  P "T=$2 O='$3'
     t() { local s=\$(date +%s.%N); \"\$@\" >/dev/null 2>&1 || echo FAIL >&2; echo \"\$(date +%s.%N) - \$s\" | bc 2>/dev/null || python3 -c \"print(\$(date +%s.%N) - \$s)\"; }
     for r in \$(seq $ROUNDS); do
       echo setup \$(t ssh \$O \$T true)
       ssh \$O -o ControlMaster=yes -o ControlPath=/tmp/cm -o ControlPersist=60 -fN \$T
       echo echo \$(t ssh \$O -o ControlPath=/tmp/cm \$T true)
       ssh \$O -o ControlPath=/tmp/cm -O exit \$T 2>/dev/null
       rm -rf /tmp/clone; echo clone \$(t env GIT_SSH_COMMAND=\"ssh \$O\" git clone -q \$T:repo.git /tmp/clone)
       echo scp \$(t scp -q \$O \$T:blob /tmp/blob)
     done" > "/tmp/sshlab-$1.txt" 2>/dev/null || true
  python3 - "$1" "/tmp/sshlab-$1.txt" <<'PY'
import statistics, sys
v = {}
for line in open(sys.argv[2]):
    k, *x = line.split()
    if x:
        try: v.setdefault(k, []).append(float(x[0]))
        except ValueError: pass
f = lambda k: f"{statistics.median(v[k]):6.2f}s" if v.get(k) else "  fail "
print(f"  {sys.argv[1]:<8} new ssh session {f('setup')}   command on open session {f('echo')}   git clone {f('clone')}   scp 10 MB {f('scp')}")
PY
}

for m in $MODES; do
  case "$m" in
    direct) bench direct 203.0.113.20 "" ;;
    awg)
      P "(cd /src && python3 scripts/lab/tun_client.py --host 198.51.100.10 --psk-hex $PSK --pin $PIN \
          --carriers $CARRIERS --route 203.0.113.20/32 >/tun.log 2>&1 &)"
      for _ in $(seq 60); do P "grep -q 'tun-client:' /tun.log" && break; sleep 1; done
      P "ip link add wg0 type wireguard && wg set wg0 private-key /wg.key peer '$HOME_WG' allowed-ips 192.0.2.1/32 \
           endpoint 203.0.113.20:51820 persistent-keepalive 25 && ip addr add 192.0.2.2/24 dev wg0 && ip link set wg0 mtu 1280 up"
      bench awg 192.0.2.1 ""
      P "ip link del wg0; pkill -f '[t]un_client.py' || true; ip route add 203.0.113.0/24 via 198.51.100.10 2>/dev/null || true" ;;
    gateway)
      P "(cd /src && python3 satmux.py client --profile '$PROFILE' --carriers $CARRIERS --socks-port 1080 \
          --http-port 18080 --fast-port 18081 --gh-sock '' >/client.log 2>&1 &)"
      for _ in $(seq 90); do P "grep -q 'warm pool ${CARRIERS}/${CARRIERS}' /client.log" && break; sleep 1; done
      bench gateway gw ""
      P "pkill -f '[s]atmux.py client' || true" ;;
  esac
done
