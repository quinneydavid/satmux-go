#!/usr/bin/env bash
# The debug APK on a clean emulator in the lab's android-lab service, over a plane-like link:
# install, grant the VPN without the consent dialog, open the app, screenshots and the screen's
# layout, crash check. Exits 0 only if the run passed with no crash.
#
#   scripts/android-lab.sh [--api 34|35] [--latency 600] [--loss 1] [--out dir]
#
# Needs ~/.config/shipops/android-lab.env (ANDROID_LAB_URL, ANDROID_LAB_KEY), written by ShipOps for
# needs.integrations: android-lab. Build the APK first: make android.
set -euo pipefail
API=35 LATENCY=600 LOSS=1 OUT=.android-lab-out
while [ $# -gt 0 ]; do
  case "$1" in
    --api) API="$2"; shift ;; --latency) LATENCY="$2"; shift ;; --loss) LOSS="$2"; shift ;;
    --out) OUT="$2"; shift ;; *) sed -n '2,9p' "$0" >&2; exit 2 ;;
  esac
  shift
done
ENV="$HOME/.config/shipops/android-lab.env"
[ -f "$ENV" ] || { echo "android-lab: $ENV missing (needs.integrations: android-lab)" >&2; exit 1; }
set -a; . "$ENV"; set +a
APK=android/app/build/outputs/apk/debug/app-debug.apk
[ -f "$APK" ] || { echo "android-lab: $APK missing (make android)" >&2; exit 1; }
mkdir -p "$OUT"
spec=$(python3 -I - "$API" "$LATENCY" "$LOSS" <<'PY'
import json, sys
api, latency, loss = sys.argv[1:]
print(json.dumps({
    "api_level": int(api),
    "grant": ["vpn", "notifications"],
    "network": {"latency_ms": int(latency), "loss_pct": float(loss)},
    "adb_steps": [
        "am start -W -n app.satmux/.MainActivity",
        "sleep 5", "screenshot launch", "uidump",
        "input keyevent KEYCODE_HOME", "sleep 1",
        "am start -W -n app.satmux/.MainActivity", "sleep 3", "screenshot resume",
    ],
    "post_steps": ["dumpsys activity top", "dumpsys connectivity"],
    "timeout_s": 600,
}))
PY
)
resp=$(curl -sS --fail-with-body -H "Authorization: Bearer $ANDROID_LAB_KEY" -F "apk=@$APK" -F "spec=$spec" "$ANDROID_LAB_URL/runs")
id=$(python3 -I -c 'import json,sys; print(json.load(sys.stdin)["id"])' <<< "$resp")
echo "android-lab run $id queued"
state=queued
while :; do
  run=$(curl -fsS -H "Authorization: Bearer $ANDROID_LAB_KEY" "$ANDROID_LAB_URL/runs/$id?wait=110")
  state=$(python3 -I -c 'import json,sys; print(json.load(sys.stdin)["state"])' <<< "$run")
  case "$state" in passed|failed|error|cancelled) break ;; esac
done
printf '%s\n' "$run" > "$OUT/run-$id.json"
python3 -I - "$OUT/run-$id.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
print("state:", r["state"], "| page:", r.get("page", ""))
if r.get("error"):
    print("error:", r["error"])
for g in r.get("grants", []):
    print("grant:", g)
for s in r.get("steps", []):
    if s.get("exit_code"):
        print("step failed:", s.get("cmd"), s.get("exit_code"), (s.get("output") or "")[:200])
for c in r.get("crashes", []):
    print("crash:", str(c)[:400])
print("timings:", r.get("timings"))
sys.exit(0 if r["state"] == "passed" and not r.get("crashes") else 1)
PY
