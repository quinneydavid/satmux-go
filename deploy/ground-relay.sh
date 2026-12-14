#!/usr/bin/env bash
# Install or update the satmux ground relay on a Linux VM (Debian/Ubuntu, systemd).
#
#   deploy/ground-relay.sh remote root@203.0.113.7 [--name laptop] [--no-tun]
#       copy satmux to that VM over ssh, install it as a systemd service, print a client profile
#   sudo deploy/ground-relay.sh install [--name laptop] [--host 203.0.113.7] [--public-port 443] [--no-tun] [--bind 127.0.0.1]
#       the same, on the machine you are on
#   sudo deploy/ground-relay.sh install --pair CODE@HOME --relay-name NAME --admin-key KEY [--pair-pin PIN] [--admin-from CIDR]
#       one of your servers: trusts satmuxctl's key (KEY, from the page) and asks the home relay HOME
#       to add it; approve it on the page (Your Servers). Pushes are accepted from HOME's address
#       unless --admin-from says otherwise
#   sudo /opt/satmux/ground-relay.sh add-key <name> [--host ADDR] [--public-port 8444] [--alt-port 443] [--relay H:P~PIN]
#       another device / rotation (keeps old keys). The device key stays in devices.txt; this relay's
#       keyring holds only the key derived for its name (--relay adds more relays to the profile)
#   sudo /opt/satmux/ground-relay.sh profile <name> --host ADDR [--public-port 8444] [--alt-port 443]
#       reprint a key's profile
#       (same key and pin) after the relay moved to a new address or port
#   sudo /opt/satmux/ground-relay.sh revoke-key <name>               remove a key; its carriers get GOAWAY
#   sudo /opt/satmux/ground-relay.sh rotate-cert                     new certificate (new pin): every device
#       needs a new profile afterwards (reprint them with `profile`)
#   sudo /opt/satmux/ground-relay.sh uninstall
#
# Pick a VM close to where your flight's satellite traffic reaches the ground (see README).
# The relay listens on TCP 8444; open it in the provider's firewall, or forward a public port to it
# (443 gets through almost every network) and pass --public-port so profiles carry that port; with
# --alt-port 8444 (also forwarded) clients fall back to it where a cabin proxies port 443.
# After every device has an app with the v5 handshake, add --no-v4 to SATMUX_ARGS in
# /etc/default/satmux: the relay then answers everyone without a key like a plain web server.
# Health and metrics stay on 127.0.0.1:8445.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
STATE=/var/lib/satmux
die() { echo "ground-relay: $*" >&2; exit 1; }

public_addr() {
  local a=""
  command -v curl >/dev/null && a="$(curl -fsS --max-time 5 https://api.ipify.org 2>/dev/null || true)"
  [ -n "$a" ] || a="$(hostname -I 2>/dev/null | awk '{print $1}')"
  echo "$a"
}

cmd_install() {
  local name=default host="" tun=1 bind=0.0.0.0 pport=8444 alt=""
  local pair="" ppin="" rname="" akey="" afrom=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --name) name="$2"; shift ;;
      --pair) pair="$2"; shift ;;
      --pair-pin) ppin="$2"; shift ;;
      --relay-name) rname="$2"; shift ;;
      --admin-key) akey="$2"; shift ;;
      --admin-from) afrom="$2"; shift ;;
      --host) host="$2"; shift ;;
      --public-port) pport="$2"; shift ;;
      --alt-port) alt="$alt --alt-port $2"; shift ;;
      --relay) alt="$alt --relay $2"; shift ;;
      --no-tun) tun=0 ;;
      --bind) bind="$2"; shift ;;
      *) die "unknown option $1" ;;
    esac
    shift
  done
  [ "$(id -u)" = 0 ] || die "install needs root"
  if [ -n "$pair" ] || [ -n "$akey" ]; then
    [ -n "$rname" ] && [ -n "$akey" ] || die "--pair needs --relay-name and --admin-key (copy the command from the page)"
    case "$akey" in *[!A-Za-z0-9+/=]*) die "--admin-key: not a key" ;; esac
  fi
  if ! command -v python3 >/dev/null || ! command -v openssl >/dev/null || ! command -v iptables >/dev/null; then
    apt-get -o DPkg::Lock::Timeout=900 update -qq \
      && DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=900 install -y -qq python3 openssl iptables iproute2 >/dev/null
  fi
  python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' || die "python 3.9+ needed"
  # Userspace WireGuard for VPNs added on the page (Runs On this server); optional.
  if ! command -v wireguard-go >/dev/null && ! command -v amneziawg-go >/dev/null; then
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=900 install -y -qq wireguard-go >/dev/null 2>&1 || true
  fi
  # OpenVPN for .ovpn profiles added on the page (Runs On this server); optional. Only the openvpn
  # program: its own service stays off.
  if ! command -v openvpn >/dev/null; then
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=900 install -y -qq --no-install-recommends openvpn >/dev/null 2>&1 || true
    systemctl disable --now openvpn.service >/dev/null 2>&1 || true
  fi
  install -d -m 0755 /opt/satmux
  install -m 0755 "$ROOT/satmux.py" /opt/satmux/satmux.py
  install -m 0644 "$ROOT/VERSION" /opt/satmux/VERSION
  install -m 0755 "$HERE/ground-relay.sh" /opt/satmux/ground-relay.sh
  install -m 0755 "$HERE/relay-start" /opt/satmux/relay-start
  # The Rust relay when the release carries it; otherwise satmux.py (an old binary would win)
  if [ -f "$ROOT/satmux-relay" ]; then install -m 0755 "$ROOT/satmux-relay" /opt/satmux/satmux-relay
  else rm -f /opt/satmux/satmux-relay; fi
  install -m 0644 "$HERE/satmux.service" /etc/systemd/system/satmux.service
  install -d -m 0700 "$STATE"
  if [ -n "$akey" ]; then
    # satmuxctl's key: only keyrings it signed are accepted; from its address only (default: the
    # home relay's current address, where satmuxctl runs).
    printf -- '-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n' "$akey" > "$STATE/admin.pub"
    openssl pkey -pubin -in "$STATE/admin.pub" -noout 2>/dev/null || die "--admin-key: not a key"
    if [ -z "$afrom" ]; then
      local home="${pair#*@}"
      home="${home%:*}"; home="${home#[}"; home="${home%]}"
      afrom="$(getent ahostsv4 "$home" 2>/dev/null | awk 'NR==1{print $1}')"
      [ -n "$afrom" ] || die "cannot resolve $home; pass --admin-from (your home's public address)"
      afrom="$afrom/32"
    fi
    args="--host $bind"
    [ "$tun" = 1 ] && args="$args --tun"
    args="$args --relay-name $rname --admin-pubkey $STATE/admin.pub --admin-from $afrom"
    printf '# Extra arguments for satmux.py server\nSATMUX_ARGS="%s"\n' "$args" > /etc/default/satmux
  elif [ ! -f /etc/default/satmux ]; then
    args="--host $bind"
    [ "$tun" = 1 ] && args="$args --tun"
    printf '# Extra arguments for satmux.py server\nSATMUX_ARGS="%s"\n' "$args" > /etc/default/satmux
  fi
  # BBR + fair queueing for the ground-to-cabin direction.
  cat > /etc/sysctl.d/90-satmux.conf <<'SYSCTL'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.ip_forward = 1
net.core.rmem_max = 4194304
net.core.wmem_max = 4194304
# Warm carriers stay warm: no slow-start restart after a quiet spell (a 600 ms link pays ~1 s each time).
net.ipv4.tcp_slow_start_after_idle = 0
SYSCTL
  modprobe tcp_bbr 2>/dev/null || true
  sysctl -q --system || true
  # A key is known when the keyring or devices.txt names it: once satmuxctl pushes keyrings, a key
  # made at first boot (e.g. "bootstrap") is gone from the keyring but still in devices.txt, and
  # making it again would fail and stop a rebuild.
  if ! grep -qs "^$name " "$STATE/keyring.txt" "$STATE/devices.txt"; then
    keygen_profile "$name" "${host:-${rname:-$(public_addr)}}" "$pport" "$alt"
  fi
  systemctl daemon-reload
  systemctl enable --now satmux >/dev/null
  systemctl restart satmux
  for _ in $(seq 1 20); do
    curl -fsS http://127.0.0.1:8445/healthz >/dev/null 2>&1 && break
    sleep 0.5
  done
  echo "satmux relay $(cat /opt/satmux/VERSION): $(curl -fsS http://127.0.0.1:8445/healthz 2>/dev/null || echo 'NOT HEALTHY: journalctl -u satmux')"
  if [ -n "$pair" ]; then
    # Once, not on every start: the code is good for one server. Retries until satmuxctl has told
    # the home relay about the code (within a minute or so), for up to 15 minutes.
    local paddr=()
    [ -n "$host" ] && paddr=(--addr "$host")
    [ -n "$ppin" ] && paddr+=(--home-pin "$ppin")
    if python3 /opt/satmux/satmux.py pair "$pair" --cert "$STATE/cert.pem" --relay-name "$rname" \
         --port "$pport" "${paddr[@]}"; then
      echo "Approve the server on the page: Your Servers."
    else
      die "the home relay did not take the pairing code; make a new one on the page and run this again"
    fi
    return 0
  fi
  if grep -qs '^profile:' "$STATE/profile-$name.txt"; then
    echo "client profile (secret: share only with your own devices):"
    grep '^profile:' "$STATE/profile-$name.txt" | cut -d' ' -f2-
  else
    echo "keys came with the relay (region bundle): profiles are made where the device keys are"
  fi
}

cmd_add_key() {
  [ "$(id -u)" = 0 ] || die "needs root"
  local name="${1:-}"; shift || true
  [ -n "$name" ] || die "add-key <name>"
  local host="" pport=8444 alt=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --host) host="$2"; shift ;;
      --public-port) pport="$2"; shift ;;
      --alt-port) alt="$alt --alt-port $2"; shift ;;
      --relay) alt="$alt --relay $2"; shift ;;
      *) die "unknown option $1" ;;
    esac
    shift
  done
  keygen_profile "$name" "${host:-$(public_addr)}" "$pport" "$alt"
  systemctl reload satmux
  grep '^profile:' "$STATE/profile-$name.txt" | cut -d' ' -f2- || true
}

# A new key and its profile file. Written to a temporary file first: "keygen > profile.txt" emptied
# the profile when keygen failed (the shell truncates before running it), and a later install then
# stopped on the empty file (relay rebuild of Dec 2026: no admin settings, no firewall, SSH on).
keygen_profile() {
  local name=$1 host=$2 pport=$3 alt=$4
  # shellcheck disable=SC2086  # $alt: "--alt-port N ..." split on purpose
  python3 /opt/satmux/satmux.py keygen --state-dir "$STATE" --name "$name" --host "$host" --port "$pport" $alt \
    > "$STATE/profile-$name.txt.new"
  chmod 600 "$STATE/profile-$name.txt.new"
  mv -f "$STATE/profile-$name.txt.new" "$STATE/profile-$name.txt"
}

cmd_profile() {
  [ "$(id -u)" = 0 ] || die "needs root"
  local name="${1:-}"; shift || true
  [ -n "$name" ] || die "profile <name> --host ADDR [--public-port 443]"
  local host="" pport=8444 alt=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --host) host="$2"; shift ;;
      --public-port) pport="$2"; shift ;;
      --alt-port) alt="$alt --alt-port $2"; shift ;;
      --relay) alt="$alt --relay $2"; shift ;;
      *) die "unknown option $1" ;;
    esac
    shift
  done
  [ -n "$host" ] || die "profile needs --host (the address devices dial)"
  # shellcheck disable=SC2086
  python3 /opt/satmux/satmux.py profile "$name" --state-dir "$STATE" --host "$host" --port "$pport" $alt \
    | tee "$STATE/profile-$name.txt.new"
  printf 'profile: %s\n' "$(cat "$STATE/profile-$name.txt.new")" > "$STATE/profile-$name.txt"
  rm -f "$STATE/profile-$name.txt.new"
  chmod 600 "$STATE/profile-$name.txt"
}

cmd_rotate_cert() {
  [ "$(id -u)" = 0 ] || die "needs root"
  local stamp; stamp="$(date +%Y%m%d%H%M%S)"
  [ -f "$STATE/cert.pem" ] && mv "$STATE/cert.pem" "$STATE/cert.pem.$stamp" && mv "$STATE/key.pem" "$STATE/key.pem.$stamp"
  python3 -c 'import sys; sys.path.insert(0, "/opt/satmux"); import satmux; satmux.ensure_cert(sys.argv[1])' "$STATE"
  systemctl restart satmux
  echo "new certificate, pin $(python3 /opt/satmux/satmux.py pin "$STATE/cert.pem")"
  echo "old one kept as cert.pem.$stamp; reprint each device's profile: ground-relay.sh profile <name> --host ..."
}

cmd_revoke_key() {
  [ "$(id -u)" = 0 ] || die "needs root"
  local name="${1:-}"
  [ -n "$name" ] || die "revoke-key <name>"
  grep -q "^$name " "$STATE/keyring.txt" || die "no key named $name"
  sed -i "/^$name /d" "$STATE/keyring.txt"
  rm -f "$STATE/profile-$name.txt"
  systemctl reload satmux
  echo "revoked $name"
}

cmd_uninstall() {
  [ "$(id -u)" = 0 ] || die "needs root"
  systemctl disable --now satmux 2>/dev/null || true
  rm -f /etc/systemd/system/satmux.service /etc/sysctl.d/90-satmux.conf
  # NAT rules added by packet mode (default --tun-net / --tun-name).
  local net=10.77.0.0/24 dev=satmux0
  iptables -w -t nat -D POSTROUTING -s "$net" ! -o "$dev" -j MASQUERADE 2>/dev/null || true
  iptables -w -t mangle -D FORWARD -i "$dev" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
  iptables -w -t filter -D FORWARD -i "$dev" -j ACCEPT 2>/dev/null || true
  iptables -w -t filter -D FORWARD -o "$dev" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
  iptables -w -D INPUT -i "$dev" -p tcp --dport 8445 -j ACCEPT 2>/dev/null || true
  iptables -w -D INPUT -i "$dev" -p icmp --icmp-type echo-request -j ACCEPT 2>/dev/null || true
  iptables -w -D INPUT -i "$dev" -j DROP 2>/dev/null || true
  rm -rf /opt/satmux
  systemctl daemon-reload
  echo "removed satmux (state kept in $STATE; delete it to drop keys and certificate)"
}

cmd_remote() {
  local target="${1:-}"; shift || true
  [ -n "$target" ] || die "remote <user@host> [install options]"
  local tmp="/tmp/satmux-deploy-$$"
  # shellcheck disable=SC2029  # $tmp expands here on purpose
  ssh "$target" "mkdir -p $tmp/deploy"
  scp -q "$ROOT/satmux.py" "$ROOT/VERSION" "$target:$tmp/"
  scp -q "$HERE/ground-relay.sh" "$HERE/satmux.service" "$HERE/relay-start" "$target:$tmp/deploy/"
  if [ -f "$ROOT/satmux-relay" ]; then scp -q "$ROOT/satmux-relay" "$target:$tmp/"; fi
  local host="${target#*@}"
  # shellcheck disable=SC2029
  ssh "$target" "sudo bash $tmp/deploy/ground-relay.sh install --host $host $*; rm -rf $tmp"
}

case "${1:-}" in
  install) shift; cmd_install "$@" ;;
  add-key) shift; cmd_add_key "$@" ;;
  profile) shift; cmd_profile "$@" ;;
  rotate-cert) shift; cmd_rotate_cert ;;
  revoke-key) shift; cmd_revoke_key "$@" ;;
  uninstall) shift; cmd_uninstall ;;
  remote) shift; cmd_remote "$@" ;;
  *) sed -n '2,28p' "$0"; exit 2 ;;
esac
