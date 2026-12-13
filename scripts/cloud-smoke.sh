#!/usr/bin/env bash
# End-to-end check of the real Cloudflare and Vultr setup, run from a machine on the home connection:
#
#   git clone https://github.com/quinneydavid/satmux-go && cd satmux-go
#   export CF_API_TOKEN=... VULTR_API_KEY=...        # in your shell only; never printed
#   scripts/cloud-smoke.sh --zone example.net [--name satmux.example.net] [--region sg] [--keep-on-failure] [--rust]
#
# --rust: the VM gets the Rust relay too (built with `make rust-relay`: Docker), as region VMs do
# from satmuxctl's image; the check at the end says which relay answered.
# --keep-on-failure: when the relay does not come up, leave the VM running (it still expires within
# 1 hour) and print how to read its boot log on the Vultr web console; run with --cleanup-only later.
#
# What it does (each step prints PASS or FAIL):
#   1. Cloudflare: points <name> at this connection's public IPv4 (DNS-only, TTL 60; the record the
#      relay needs anyway), then creates and deletes test.<name>.
#   2. Vultr: starts a cloud relay in <region> for at most 1 hour with a throwaway key authority (in a
#      temp dir, deleted at the end): fresh Debian VM, release + region bundle in its cloud-init,
#      firewall group with tcp 443/8444 only, DNS name <region>.<name>.
#   3. Waits for it to boot, checks <region>.<name> resolves to it and port 22 is closed, then
#      connects the real client on 443 with the key derived for that name and fetches
#      https://1.1.1.1/cdn-cgi/trace through it (the exit should be the VM, in that region).
#   4. Always (also on failure or Ctrl-C): destroys the VM, removes its DNS name and the test record
#      (the home record <name> stays: the relay needs it).
#      The 1-hour expiry tag is the backstop if this machine dies mid-run.
# Needs: python3 >= 3.10, openssl, curl. Costs about one cent.
# shellcheck disable=SC2015  # "check && pass || fail": pass always succeeds
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2

zone= name= region=sg keep_on_failure=0 cleanup_only=0 rust=0
while [ $# -gt 0 ]; do
  case "$1" in
    --zone) zone="$2"; shift ;;
    --name) name="$2"; shift ;;
    --region) region="$2"; shift ;;
    --keep-on-failure) keep_on_failure=1 ;;
    --rust) rust=1 ;;
    --cleanup-only) cleanup_only=1 ;;
    -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
  shift
done
[ -n "$zone" ] || { echo "--zone <your Cloudflare zone> is required" >&2; exit 2; }
name="${name:-satmux.$zone}"
[ -n "${CF_API_TOKEN:-}" ] && [ -n "${VULTR_API_KEY:-}" ] || { echo "export CF_API_TOKEN and VULTR_API_KEY first" >&2; exit 2; }
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' || { echo "python 3.10+ needed" >&2; exit 2; }
for tool in openssl curl; do command -v "$tool" >/dev/null || { echo "$tool needed" >&2; exit 2; }; done

work="$(mktemp -d)"
chmod 700 "$work"
rm -f satmux-relay   # the release directory below is this checkout: only --rust puts the binary in
if [ "$rust" = 1 ] && [ "$cleanup_only" = 0 ]; then
  make -s rust-relay >/dev/null || { echo "make rust-relay failed (needs Docker)" >&2; exit 2; }
  cp rust/target/x86_64-unknown-linux-musl/release/satmux-relay satmux-relay
fi
export SATMUX_DNS_ZONE="$zone" SATMUX_DNS_NAME="$name" SATMUX_REGIONS="$region" SATMUX_DATA="$work/data" \
       SATMUX_RELEASE_DIR="$PWD" SATMUX_MAX_RELAYS=1 SATMUX_MAX_HOURS=1
fails=0 client_pid="" keep_vm=0
pass() { printf '  PASS  %s\n' "$*"; }
fail() { printf '  FAIL  %s\n' "$*"; fails=$((fails + 1)); }
ctl() { python3 satmuxctl.py "$@"; }

cleanup() {
  echo "== cleanup"
  rm -f satmux-relay
  [ -n "$client_pid" ] && kill "$client_pid" 2>/dev/null
  if [ "$keep_vm" = 1 ]; then
    cat <<HELP
  KEPT  the $region relay at ${ip:-?} (expires within 1 hour). To read why it did not come up:
        Vultr console -> Products -> satmux-$region -> View Console; log in as root with the password
        on the instance page, then:
          cloud-init status --long; tail -40 /root/relay-vm.log
          tail -40 /var/log/cloud-init-output.log; systemctl --no-pager status satmux nftables
        Then remove it:  scripts/cloud-smoke.sh --region $region --cleanup-only
HELP
  elif ctl relay down "$region" >/dev/null 2>&1; then pass "cloud relay $region destroyed, DNS name removed"
  else fail "could not destroy the $region relay: check the Vultr console (tag satmux; it expires within 1 h)"; fi
  python3 - <<'PY' && pass "test record removed" || fail "test record not removed"
import os, satmuxctl as c
cf = c.Cloudflare(os.environ["CF_API_TOKEN"], os.environ["SATMUX_DNS_ZONE"], os.environ["SATMUX_DNS_NAME"],
                  api=os.environ.get("SATMUX_CF_API", c.CF_API))
cf.remove("test." + cf.base)
PY
  echo "  note  $name stays: it is the record the home relay needs"
  rm -rf "$work"
  echo
  [ "$fails" = 0 ] && echo "ALL PASSED" || echo "$fails FAILED"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
if [ "$cleanup_only" = 1 ]; then exit 0; fi

echo "== 1. Cloudflare"
if out="$(ctl ddns --once 2>/dev/null)"; then pass "$name -> this connection's IPv4 (${out##* -> })"
else fail "ddns: $(echo "$out" | tail -1)"; fi
python3 - <<'PY' && pass "created and deleted test.$name" || fail "test record create/delete"
import os, satmuxctl as c
cf = c.Cloudflare(os.environ["CF_API_TOKEN"], os.environ["SATMUX_DNS_ZONE"], os.environ["SATMUX_DNS_NAME"],
                  api=os.environ.get("SATMUX_CF_API", c.CF_API))
assert cf.ensure("test." + cf.base, "192.0.2.1") in ("created", "updated", "unchanged")
assert cf.records("test." + cf.base)[0]["proxied"] is False
assert cf.remove("test." + cf.base) == 1
PY
python3 - <<'PY' && pass "satmuxctl refuses names outside $name" || fail "satmuxctl touched a name outside $name"
import os, satmuxctl as c
cf = c.Cloudflare(os.environ["CF_API_TOKEN"], os.environ["SATMUX_DNS_ZONE"], os.environ["SATMUX_DNS_NAME"],
                  api=os.environ.get("SATMUX_CF_API", c.CF_API))
try:
    cf.ensure("www." + os.environ["SATMUX_DNS_ZONE"], "192.0.2.1")
    raise SystemExit(1)
except c.DNSError:
    pass
PY

echo "== 2. Vultr: cloud relay $region (1 hour at most)"
ctl device add smoke >/dev/null 2>&1   # throwaway device key in the temp authority (no home relay here)
python3 - "$region" <<'PY'
import os, sys, satmuxctl as c
cloud = c.make_cloud(c.make_dns(), c.make_authority())
print(f"  info  cloud-init file for {sys.argv[1]}: {len(cloud._userdata(sys.argv[1]).encode()) / 1024:.1f} KiB")
PY
if up="$(ctl relay up "$region" --hours 1 2>&1)"; then
  ip="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1].splitlines()[-1])["ip"])' "$up")"
  pass "VM up at $ip, firewall group satmux (tcp 443, 8444)"
else
  fail "relay up: $(echo "$up" | tail -1)"; exit 1
fi

echo "== 3. boot, DNS, ports, a real connection"
booted=0
for _ in $(seq "${SMOKE_BOOT_TRIES:-60}"); do   # cloud-init upgrades packages first: a few minutes
  if timeout 5 openssl s_client -connect "$ip:443" -alpn http/1.1 </dev/null >/dev/null 2>&1; then booted=1; break; fi
  sleep 10
done
if [ "$booted" = 1 ]; then
  pass "relay answers TLS on $ip:443"
else
  fail "relay did not come up on 443 within 10 minutes"
  ping -c 2 -W 3 "$ip" >/dev/null 2>&1 && echo "  info  the VM answers ping" || echo "  info  the VM does not answer ping"
  timeout 5 openssl s_client -connect "$ip:8444" -alpn http/1.1 </dev/null >/dev/null 2>&1 \
    && echo "  info  but 8444 answers TLS: the relay runs, the 443 redirect is missing" \
    || echo "  info  8444 does not answer either: the relay was not installed or did not start"
  [ "$keep_on_failure" = 1 ] && keep_vm=1
  exit 1
fi
answer="$(curl -sk --max-time 10 "https://$ip/" | head -c 200)"
case "$answer" in *"404 Not Found"*) pass "without a key it is a plain web server (404)";; *) fail "unexpected answer without a key";; esac
timeout 5 bash -c "echo > /dev/tcp/$ip/22" 2>/dev/null && fail "port 22 is open" || pass "port 22 closed"
resolved="$(python3 -c "import socket,sys; print(socket.gethostbyname(sys.argv[1]))" "$region.$name" 2>/dev/null)"
[ "$resolved" = "$ip" ] && pass "$region.$name resolves to $ip" || fail "$region.$name resolves to '${resolved:-nothing}' (DNS may lag a minute)"

profile="$(python3 - "$region" <<'PY'
import json, os, sys, satmux, satmuxctl as c
a = c.make_authority()
region = sys.argv[1]
b = json.loads(a.region_bundle(region))
key = a.devices()["smoke"]["key"]
print(satmux.make_profile_uri(b["name"], 443, key, b["pin"], "smoke", proto=5, kd=True))
PY
)"
python3 satmux.py client --profile "$profile" --carriers 2 --socks-port 19180 --http-port 19181 --fast-port 19182 \
  --gh-sock "" >"$work/client.log" 2>&1 &
client_pid=$!
sleep 6
trace="$(curl -s --max-time 20 --socks5-hostname 127.0.0.1:19180 https://1.1.1.1/cdn-cgi/trace)"
exit_ip="$(echo "$trace" | sed -n 's/^ip=//p')" colo="$(echo "$trace" | sed -n 's/^colo=//p')"
if [ "$exit_ip" = "$ip" ]; then pass "client connected with the key derived for $region.$name; traffic exits at $ip (Cloudflare colo $colo)"
else fail "no traffic through the relay (exit '${exit_ip:-none}'); client log: $(tail -2 "$work/client.log" | tr '\n' ' ')"; fi
impl="$(curl -s --max-time 20 --socks5-hostname 127.0.0.1:19180 http://stats.satmux/stats.json \
  | python3 -c 'import json, sys; d = json.load(sys.stdin); print(d.get("impl", "python"), d.get("server", ""))' 2>/dev/null)"
want=python; [ "$rust" = 1 ] && want=rust
case "$impl" in "$want "*) pass "the $want relay answers (${impl#* })";; *) fail "expected the $want relay, got '${impl:-no stats page}'";; esac
