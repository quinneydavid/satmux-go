#!/usr/bin/env bash
# The app against a real relay on a clean emulator in android-lab, over a plane-like link: a
# throwaway relay (its own key, made for this run and deleted after) in a container on this
# machine; the instrumentation test connects through it and checks DNS, packets and HTTPS. The
# same container runs a WireGuard server (kernel WireGuard, throwaway keys) for DeviceVPNTest: a
# VPN on the phone next to Satmux. OnDemandConnectTest turns Wi-Fi off and on (Connect On Demand).
#
#   scripts/android-lab-connect.sh [--api 34|35] [--latency 600] [--loss 1] [--port 18444] [--wg-port 18451] [--out dir]
#
# Needs ~/.config/shipops/android-lab.env (needs.integrations: android-lab), docker, both APKs
# (make android; gradle assembleDebugAndroidTest) and the relay (cargo build -p satmux-relay).
# The emulator must reach this machine's LAN address on --port (TCP) and --wg-port (UDP).
set -euo pipefail
cd "$(dirname "$0")/.."
API=35 LATENCY=600 LOSS=1 PORT=18444 WGPORT=18451 OUT=.android-lab-out
while [ $# -gt 0 ]; do
  case "$1" in
    --api) API="$2"; shift ;; --latency) LATENCY="$2"; shift ;; --loss) LOSS="$2"; shift ;;
    --port) PORT="$2"; shift ;; --wg-port) WGPORT="$2"; shift ;; --out) OUT="$2"; shift ;;
    *) sed -n '2,12p' "$0" >&2; exit 2 ;;
  esac
  shift
done
ENV="$HOME/.config/shipops/android-lab.env"
[ -f "$ENV" ] || { echo "android-lab: $ENV missing (needs.integrations: android-lab)" >&2; exit 1; }
set -a; . "$ENV"; set +a
APK=android/app/build/outputs/apk/debug/app-debug.apk
TEST_APK=android/app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
RELAY=rust/target/release/satmux-relay
for f in "$APK" "$TEST_APK" "$RELAY"; do [ -f "$f" ] || { echo "android-lab: $f missing" >&2; exit 1; }; done
LANIP=$(ip -4 route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
[ -n "$LANIP" ] || { echo "android-lab: no LAN address" >&2; exit 1; }

# the throwaway relay: packet mode on a real TUN, NAT to the internet, its own key and certificate
docker build -q -t satmux-androidlab-relay - >/dev/null <<'DOCKER'
FROM debian:trixie
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    python3 openssl iproute2 iptables ca-certificates wireguard-tools >/dev/null
DOCKER
NAME=satmux-androidlab-relay
docker rm -f "$NAME" >/dev/null 2>&1 || true
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT
docker run -d --rm --name "$NAME" --cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 \
  -p "$PORT:8444" -p "$WGPORT:51820/udp" -v "$PWD:/src:ro" satmux-androidlab-relay sleep infinity >/dev/null
docker exec "$NAME" sh -c "mkdir -p /st && python3 /src/satmux.py keygen --state-dir /st --name android-lab \
  --host $LANIP --port $PORT >/st/keygen.out 2>&1"
docker exec -d "$NAME" sh -c "/src/$RELAY server --state-dir /st --keyring /st/keyring.txt --port 8444 --health-port 8445 \
  --geoip-url '' --no-ground-probe --tun >/st/relay.log 2>&1"
PROFILE=$(docker exec "$NAME" sh -c "grep -o 'satmux://[^ ]*' /st/keygen.out | head -1")
[ -n "$PROFILE" ] || { echo "android-lab: no profile from keygen" >&2; exit 1; }
# the WireGuard server: 198.51.100.1 in its network, the phone 198.51.100.2
docker exec "$NAME" sh -c 'umask 077; cd /st && wg genkey >srv.key && wg pubkey <srv.key >srv.pub \
  && wg genkey >cli.key && wg pubkey <cli.key >cli.pub && ip link add wg0 type wireguard \
  && wg set wg0 listen-port 51820 private-key srv.key peer "$(cat cli.pub)" allowed-ips 198.51.100.2/32 \
  && ip addr add 198.51.100.1/24 dev wg0 && ip link set wg0 up'
VPN=$(docker exec "$NAME" sh -c "printf '[Interface]\nPrivateKey = %s\nAddress = 198.51.100.2/32\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = 198.51.100.0/24\nPersistentKeepalive = 25\n' \
  \"\$(cat /st/cli.key)\" \"\$(cat /st/srv.pub)\" $LANIP:$WGPORT")
for _ in $(seq 20); do timeout 2 bash -c "</dev/tcp/$LANIP/$PORT" 2>/dev/null && break; sleep 0.5; done

mkdir -p "$OUT"
spec=$(python3 -I - "$API" "$LATENCY" "$LOSS" "$PROFILE" "$VPN" <<'PY'
import json, sys
api, latency, loss, profile, vpn = sys.argv[1:]
print(json.dumps({
    "api_level": int(api),
    "grant": ["vpn", "notifications"],
    "network": {"latency_ms": int(latency), "loss_pct": float(loss)},
    "instrumentation": {"runner": "app.satmux.test/androidx.test.runner.AndroidJUnitRunner",
                        # hex: adb passes arguments through a shell, which a link's characters don't survive
                        "args": {"profile_hex": profile.encode().hex(), "vpn_hex": vpn.encode().hex(),
                                 "class": "app.satmux.ConnectTest,app.satmux.DeviceVPNTest,app.satmux.OnDemandConnectTest"}},
    "post_steps": ["screenshot after", "dumpsys connectivity"],
    "timeout_s": 900,
}))
PY
)
resp=$(curl -sS --fail-with-body -H "Authorization: Bearer $ANDROID_LAB_KEY" \
  -F "apk=@$APK" -F "test_apk=@$TEST_APK" -F "spec=$spec" "$ANDROID_LAB_URL/runs")
id=$(python3 -I -c 'import json,sys; print(json.load(sys.stdin)["id"])' <<< "$resp")
echo "android-lab run $id queued"
while :; do
  run=$(curl -fsS -H "Authorization: Bearer $ANDROID_LAB_KEY" "$ANDROID_LAB_URL/runs/$id?wait=110")
  state=$(python3 -I -c 'import json,sys; print(json.load(sys.stdin)["state"])' <<< "$run")
  case "$state" in passed|failed|error|cancelled) break ;; esac
done
# the profile and the VPN config carry throwaway keys: keep them out of the saved result
printf '%s' "$run" | P="$PROFILE" V="$VPN" python3 -I -c 'import os, sys
p, v = os.environ["P"], os.environ["V"]
sys.stdout.write(sys.stdin.read().replace(p.encode().hex(), "(throwaway)").replace(p, "satmux://(throwaway)")
                 .replace(v.encode().hex(), "(throwaway)"))' > "$OUT/run-$id.json"
docker exec "$NAME" sh -c "tail -20 /st/relay.log" > "$OUT/relay-$id.log" 2>&1 || true
python3 -I - "$OUT/run-$id.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
print("state:", r["state"], "| page:", r.get("page", ""))
if r.get("error"):
    print("error:", r["error"])
print("tests:", r.get("tests"))
for f in r.get("failures", []):
    print("failure:", f.get("test"), str(f.get("message"))[:600])
for c in r.get("crashes", []):
    print("crash:", str(c)[:400])
print("timings:", r.get("timings"))
sys.exit(0 if r["state"] == "passed" and not r.get("crashes") else 1)
PY
