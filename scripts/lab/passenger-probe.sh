#!/usr/bin/env bash
# A passenger on the travel router: what each of its connections gets, over and over, as CSV.
# Run it on a machine joined to the router by Wi-Fi, by Ethernet or both, while the plane
# (plane-wifi.sh, on another machine or the router's own uplink) steps through its conditions.
#
#   scripts/lab/passenger-probe.sh [-i wlan0] [-i enp0s1] [-m minutes] [-r root@<router>] > run.csv
#
# Columns: time (ISO, local), interface, test, value, ok
#   ttfb       seconds to the first byte of a small HTTPS answer (new connection each time)
#   download   Mbit/s for 5 MB over HTTPS
#   dns        seconds for a DNS question over UDP to 9.9.9.9 (rides the router's UDP path)
#   quic       seconds until UDP 443 is refused (the router refuses QUIC; ok = refused within 2 s)
#   ping       round trip in ms to 1.1.1.1 (ICMP, not carried by satmux: the plane's own latency)
#   router     the router's carriers and UDP state (with -r: ssh to the router, keys only)
# Every test binds to the interface (SO_BINDTODEVICE, unprivileged on Linux 5.7+). Each interface
# must have a route to the internet of its own (NetworkManager: a default route
# with a higher metric than the main one), so binding a test to it sends it through the router.
set -uo pipefail

IFACES=() MINUTES=30 ROUTER=""
while getopts "i:m:r:" o; do
  case $o in
    i) IFACES+=("$OPTARG") ;;
    m) MINUTES=$OPTARG ;;
    r) ROUTER=$OPTARG ;;
    *) sed -n '2,20p' "$0" >&2; exit 2 ;;
  esac
done
[ ${#IFACES[@]} -gt 0 ] || { sed -n '2,20p' "$0" >&2; exit 2; }

TRACE=https://www.cloudflare.com/cdn-cgi/trace
DOWN="https://speed.cloudflare.com/__down?bytes=5000000"
now() { date +%Y-%m-%dT%H:%M:%S%z; }
row() { printf '%s,%s,%s,%s,%s\n' "$(now)" "$1" "$2" "$3" "$4"; }

dns() {   # <interface>: seconds for an A question to 9.9.9.9 over UDP, through that interface
  python3 -I - "$1" <<'PY'
import socket, sys, time, random
q = random.randrange(65536).to_bytes(2, "big") + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
q += b"".join(bytes([len(p)]) + p.encode() for p in "example.com".split(".")) + b"\x00\x00\x01\x00\x01"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, sys.argv[1].encode()); s.settimeout(5)
t = time.monotonic(); s.sendto(q, ("9.9.9.9", 53))
try:
    a, _ = s.recvfrom(1500); print("%.3f" % (time.monotonic() - t), "1" if a[:2] == q[:2] else "0")
except OSError:
    print("5.000 0")
PY
}

quic() {  # <interface>: how fast UDP 443 is refused (an ICMP unreachable from the router)
  python3 -I - "$1" <<'PY'
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, sys.argv[1].encode()); s.settimeout(2)
s.connect(("1.1.1.1", 443)); t = time.monotonic()
try:
    s.send(b"\xc0" + b"\x00" * 1199); s.recv(1500); print("%.3f 0" % (time.monotonic() - t))
except ConnectionRefusedError:
    print("%.3f 1" % (time.monotonic() - t))
except OSError:
    print("2.000 0")
PY
}

addr() { ip -4 -o addr show dev "$1" 2>/dev/null | awk '{split($4,a,"/"); print a[1]; exit}'; }

echo "time,interface,test,value,ok"
end=$(( $(date +%s) + MINUTES * 60 ))
while [ "$(date +%s)" -lt "$end" ]; do
  for i in "${IFACES[@]}"; do
    a=$(addr "$i")
    [ -n "$a" ] || { row "$i" link "" 0; continue; }
    v=$(curl -s --interface "$i" -o /dev/null -m 15 -w '%{time_starttransfer}' "$TRACE") && row "$i" ttfb "$v" 1 || row "$i" ttfb "${v:-15}" 0
    v=$(curl -s --interface "$i" -o /dev/null -m 60 -w '%{speed_download}' "$DOWN") \
      && row "$i" download "$(awk -v b="$v" 'BEGIN{printf "%.2f", b*8/1e6}')" 1 || row "$i" download 0 0
    read -r v ok < <(dns "$i"); row "$i" dns "$v" "$ok"
    read -r v ok < <(quic "$i"); row "$i" quic "$v" "$ok"
    v=$(ping -n -q -I "$i" -c 5 -W 3 1.1.1.1 2>/dev/null | awk -F/ '/^rtt|^round-trip/{print $5}')
    [ -n "$v" ] && row "$i" ping "$v" 1 || row "$i" ping "" 0
  done
  if [ -n "$ROUTER" ]; then
    v=$(ssh -o BatchMode=yes -o ConnectTimeout=5 "$ROUTER" cat /tmp/satmux-status.json 2>/dev/null \
      | python3 -I -c 'import json,sys; d=json.load(sys.stdin); u=d.get("udp") or {}; print("%s/%s udp=%s" % (d.get("carriers"), d.get("wanted"), u.get("up")))' 2>/dev/null)
    [ -n "$v" ] && row router carriers "\"$v\"" 1 || row router carriers "" 0
  fi
done
