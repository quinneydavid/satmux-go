#!/usr/bin/env bash
# Turn a fresh, minimal Debian VM into a dedicated satmux relay: nothing else on it. Made for rebuilds:
# every upgrade is a new VM from the same cloud image, with the code handed in by cloud-init
# (scripts/relay-userdata.py builds that file) and the keys on a separate disk that outlives the VM.
#
#   bash deploy/relay-vm.sh --host relay.example.com --public-port 8444 --alt-port 443 --keys phone,laptop \
#       [--state-disk /dev/sdb] [--dns 192.0.2.53] [--ntp 192.0.2.123] [--ssh-from 192.0.2.10/32] \
#       [--relay-args "--no-v4"] [--src DIR] [--no-print] [--bundle FILE] [--redirect-port 993 ...]
#       [--admin-pubkey FILE --admin-from CIDR]
#
# Keys managed by satmuxctl: --admin-pubkey is satmuxctl's public signing key (`satmuxctl
# admin-pubkey`; public, not a secret) and --admin-from the network satmuxctl connects from. The relay
# then accepts signed keyrings pushed by satmuxctl from that network only; the keys made at first boot
# are placeholders until the first push.
#
# Cloud relay (a region VM): --bundle FILE is the JSON from `satmux.py region-bundle` (certificate,
# key and derived keyring for that region's name): no keys are made on the VM, and its pin stays the
# same on every VM. --redirect-port P forwards TCP P to the relay on the VM itself (no router in front;
# cloud relays use 993 and 443). --redirect-443 is --redirect-port 443.
#
# What it does:
#   1. keys on their own disk: --state-disk is mounted at /var/lib/satmux (formatted only when it is
#      completely blank), so a rebuilt VM keeps the same keys and certificate pin;
#   2. installs the relay from --src (default: the tree this script is in) with one key per --keys name;
#      keys that already exist are kept, so on a rebuild no device needs a new profile;
#   3. host firewall (nftables, table inet satmux_host), the second layer under the network firewall:
#        in:   tcp 8444 (the carrier port; forward public ports to it), ping, replies; SSH only from
#              --ssh-from (default: none, console only)
#        out:  the internet; NOT any private / LAN / CGNAT / link-local range, except --dns and --ntp
#        forwarded tunnel traffic: the internet only, never a private range
#   4. unattended security upgrades; SSH off unless --ssh-from is given;
#   5. prints each profile (and a QR code) on this console; with --no-print (cloud-init, whose output
#      lands in the hypervisor's console log) it does not: read them later on the console with
#      `sudo /opt/satmux/show-profiles`.
#
# The relay itself already refuses private destinations (satmux.py EgressPolicy); this
# keeps that true even if the relay process is compromised. Profiles are secrets: they hold the
# device's key. Re-running is safe. `--print-firewall` prints the rules and changes nothing.
set -eEuo pipefail
fail_at=""
die() { fail_at="$*"; echo "relay-vm: $*" >&2; exit 1; }

# A hardened relay has no login, so a failure must be readable on the VM console: the reason goes to
# /etc/issue (printed above the console's login prompt) and to the console itself. A failed run
# also switches SSH off, so it never leaves a relay half set up and open.
on_exit() {
  local code=$1
  [ "$code" = 0 ] || [ "${PRINT_ONLY:-0}" = 1 ] && return 0
  [ "$(id -u)" = 0 ] || return 0
  { echo; echo "satmux relay-vm FAILED (exit $code): ${fail_at:-unknown}"
    echo "Log: /root/relay-vm.log (cloud-init output). Fix the user-data and rebuild."; echo; } \
    | tee -a /etc/issue /dev/console >/dev/null 2>&1 || true
  if [ -z "${ssh_from:-}" ]; then systemctl disable -q --now ssh.service ssh.socket 2>/dev/null || true; fi
}
trap 'fail_at="${fail_at:-line $LINENO: $BASH_COMMAND}"' ERR
trap 'on_exit $?' EXIT

src="$(cd "$(dirname "$0")/.." && pwd)" host="" pport=8444 alts=() keys="default"
dns="" ntp="" ssh_from="" state_disk="" relay_args="" bundle="" redirects="" admin_pub="" admin_from=""
STATE=/var/lib/satmux
PRIVATE="10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 198.18.0.0/15"
PRIVATE6="fc00::/7, fe80::/10"
while [ $# -gt 0 ]; do
  case "$1" in
    --src) src="$2"; shift ;;
    --state-disk) state_disk="$2"; shift ;;
    --relay-args) relay_args="$2"; shift ;;
    --bundle) bundle="$2"; shift ;;
    --redirect-443) redirects="${redirects:+$redirects, }443" ;;
    --redirect-port)
      case "$2" in ''|*[!0-9]*) die "--redirect-port needs a port number" ;; esac
      [ "$2" -ge 1 ] && [ "$2" -le 65535 ] && [ "$2" != 8444 ] || die "--redirect-port: not a port to forward: $2"
      redirects="${redirects:+$redirects, }$2"; shift ;;
    --admin-pubkey) admin_pub="$2"; shift ;;
    --admin-from) admin_from="$2"; shift ;;
    --host) host="$2"; shift ;;
    --public-port) pport="$2"; shift ;;
    --alt-port) alts+=("$2"); shift ;;
    --keys) keys="$2"; shift ;;
    --dns) dns="$2"; shift ;;
    --ntp) ntp="$2"; shift ;;
    --ssh-from) ssh_from="$2"; shift ;;
    --print-firewall) PRINT_ONLY=1 ;;
    --no-print) NO_PRINT=1 ;;
    -h|--help) sed -n '2,28p' "$0"; exit 0 ;;
    *) die "unknown option $1" ;;
  esac
  shift
done

ipv4_list() {   # "a,b" -> "a, b" after checking each is an IPv4 address or CIDR
  local out="" x
  IFS=',' read -ra xs <<< "$1"
  for x in "${xs[@]}"; do
    [[ "$x" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$ ]] || die "not an IPv4 address/CIDR: $x"
    out="${out:+$out, }$x"
  done
  echo "$out"
}

firewall() {
  local dns_set ntp_set ssh_set
  dns_set="$(ipv4_list "$dns")" ntp_set="$(ipv4_list "$ntp")" ssh_set="$(ipv4_list "$ssh_from")"
  cat <<NFT
# satmux relay host firewall (written by deploy/relay-vm.sh). Second layer: the network firewall
# enforces the same. satmux adds its own NAT / tunnel rules through iptables; both must accept.
table inet satmux_host
delete table inet satmux_host
table inet satmux_host {
  set private4 { type ipv4_addr; flags interval; elements = { $PRIVATE } }
  set private6 { type ipv6_addr; flags interval; elements = { $PRIVATE6 } }

  chain input {
    type filter hook input priority 0; policy drop;
    iif lo accept
    ct state invalid drop
    ct state established,related accept
    iifname "satmux0" ip protocol icmp icmp type echo-request accept
    iifname "satmux0" tcp dport 8445 accept           # relay stats, for tunnel clients only
    iifname "satmux0" drop
    tcp dport 8444 accept                             # the carrier port
    ip protocol icmp icmp type { echo-request, destination-unreachable, time-exceeded } limit rate 20/second accept
    ip6 nexthdr icmpv6 accept                         # neighbour discovery
    meta l4proto udp udp sport 67 udp dport 68 accept # DHCP replies
$( [ -n "$ssh_set" ] && echo "    ip saddr { $ssh_set } tcp dport 22 accept" )
  }

$( [ -n "$redirects" ] && printf '%s\n' '  chain prerouting {' \
    '    type nat hook prerouting priority dstnat; policy accept;' \
    "    tcp dport { $redirects } redirect to :8444   # cloud relay: fallback ports straight to the relay" \
    '  }' )

  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state invalid drop
    oifname "satmux0" ct state established,related accept
    iifname "satmux0" ip daddr @private4 drop
    iifname "satmux0" ip6 daddr @private6 drop
    iifname "satmux0" tcp dport 25 drop
    iifname "satmux0" accept
  }

  chain output {
    type filter hook output priority 0; policy accept;
    oif lo accept
    ct state established,related accept
    oifname "satmux0" accept
$( [ -n "$dns_set" ] && echo "    ip daddr { $dns_set } meta l4proto { udp, tcp } th dport 53 accept" )
$( [ -n "$ntp_set" ] && echo "    ip daddr { $ntp_set } udp dport 123 accept" )
    meta l4proto udp udp sport 68 udp dport 67 accept # DHCP
    ip daddr @private4 drop
    ip6 daddr @private6 drop
    tcp dport 25 drop
  }
}
NFT
}

if [ "${PRINT_ONLY:-0}" = 1 ]; then firewall; exit 0; fi

[ "$(id -u)" = 0 ] || die "run as root (on the VM's console)"
[ -n "$host" ] || die "--host is required (the name devices dial, e.g. relay.example.com)"
if [ ! -f "$src/satmux.py" ] || [ ! -f "$src/deploy/ground-relay.sh" ]; then die "no satmux code in $src"; fi
if [ -z "$dns" ]; then
  echo "relay-vm: no --dns given: the VM may not resolve names once private ranges are blocked" >&2
fi

export DEBIAN_FRONTEND=noninteractive
# On first boot Debian's own apt timers (apt-daily, unattended-upgrades) often hold the dpkg lock:
# wait for it instead of failing.
APT=(apt-get -o DPkg::Lock::Timeout=900 -o Acquire::Retries=3)
"${APT[@]}" update -qq
"${APT[@]}" install -y -qq --no-install-recommends ca-certificates python3 openssl iptables iproute2 nftables \
  unattended-upgrades qrencode e2fsprogs >/dev/null

# 1. keys on their own disk
if [ -n "$state_disk" ]; then
  for _ in $(seq 30); do [ -b "$state_disk" ] && break; sleep 1; done
  [ -b "$state_disk" ] || die "state disk $state_disk not found"
  state_disk="$(readlink -f "$state_disk")"   # /dev/disk/by-id/... -> /dev/sdX (fstab uses the UUID)
  if [ -z "$(blkid -o value -s TYPE "$state_disk" 2>/dev/null)" ]; then
    # only a completely blank disk is formatted: no filesystem and no partition table
    [ -z "$(lsblk -no NAME "$state_disk" | tail -n +2)" ] || die "$state_disk has partitions but no filesystem: refusing to format"
    mkfs.ext4 -q -L satmux-state "$state_disk"
    echo "relay-vm: formatted the blank state disk $state_disk"
  fi
  uuid="$(blkid -o value -s UUID "$state_disk")"
  install -d -m 0700 "$STATE"
  grep -q " $STATE " /etc/fstab || echo "UUID=$uuid $STATE ext4 defaults,nodev,nosuid,noexec 0 2" >> /etc/fstab
  mountpoint -q "$STATE" || mount "$STATE"
  chmod 0700 "$STATE"
  [ -f "$STATE/keyring.txt" ] && echo "relay-vm: existing keys found on the state disk: kept"
fi

# 1b. cloud relay: certificate, key and keyring from the region bundle (no keys made here)
if [ -n "$bundle" ]; then
  [ -f "$bundle" ] || die "bundle $bundle not found"
  install -d -m 0700 "$STATE"
  python3 - "$bundle" "$STATE" <<'PY'
import json, os, sys
b = json.load(open(sys.argv[1]))
for field, name, mode in (("cert", "cert.pem", 0o644), ("key", "key.pem", 0o600), ("keyring", "keyring.txt", 0o600)):
    path = os.path.join(sys.argv[2], name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        f.write(b[field])
    os.chmod(path, mode)
print(b["name"])
PY
  keys="$(awk 'NF && $1 !~ /^#/ {print $1}' "$STATE/keyring.txt" | paste -sd, -)"
  [ -n "$keys" ] || die "the bundle has no keys"
  shred -u "$bundle" 2>/dev/null || rm -f "$bundle"
  echo "relay-vm: region certificate and keyring installed"
fi

# 2. the relay, one key per device (existing keys are kept)
alt_args=()
for a in "${alts[@]}"; do alt_args+=(--alt-port "$a"); done
IFS=',' read -ra names <<< "$keys"
bash "$src/deploy/ground-relay.sh" install --name "${names[0]}" --host "$host" --public-port "$pport" \
  "${alt_args[@]}" >/dev/null
for n in "${names[@]:1}"; do
  if ! grep -qs "^$n " "$STATE/keyring.txt" "$STATE/devices.txt"; then   # see ground-relay.sh install
    /opt/satmux/ground-relay.sh add-key "$n" --host "$host" --public-port "$pport" "${alt_args[@]}" >/dev/null
  fi
done
if [ -n "$relay_args" ]; then
  [[ "$relay_args" =~ ^[a-z0-9\ =.,/-]*$ ]] || die "--relay-args may hold only plain flags"
  grep -q -- "$relay_args" /etc/default/satmux || sed -i "s|^SATMUX_ARGS=\"\(.*\)\"|SATMUX_ARGS=\"\1 $relay_args\"|" /etc/default/satmux
fi

# 2b. keyrings pushed by satmuxctl (key authority)
if [ -n "$admin_pub" ]; then
  if [ ! -f "$admin_pub" ] || [ -z "$admin_from" ]; then die "--admin-pubkey needs the key file and --admin-from"; fi
  grep -q "BEGIN PUBLIC KEY" "$admin_pub" || die "$admin_pub is not a PEM public key"
  install -d -m 0755 /etc/satmux
  install -m 0644 "$admin_pub" /etc/satmux/admin.pub
  admin_args="--admin-pubkey /etc/satmux/admin.pub --relay-name $host"
  IFS=',' read -ra nets <<< "$(ipv4_list "$admin_from" | tr -d ' ')"
  for net in "${nets[@]}"; do admin_args="$admin_args --admin-from $net"; done
  grep -q -- "--admin-pubkey" /etc/default/satmux \
    || sed -i "s|^SATMUX_ARGS=\"\(.*\)\"|SATMUX_ARGS=\"\1 $admin_args\"|" /etc/default/satmux
  echo "relay-vm: keyrings come from satmuxctl (pushes from $admin_from)"
fi

# 3. host firewall (loaded at boot by nftables.service). Cloud images may ship their own firewall
# (Vultr's Debian/Ubuntu images enable ufw allowing only SSH): a packet must pass every firewall, so
# switch those off; this policy replaces them (and keeps SSH closed unless --ssh-from).
if command -v ufw >/dev/null 2>&1; then
  ufw --force disable >/dev/null 2>&1 || true
  echo "relay-vm: disabled ufw (replaced by the satmux host firewall)"
fi
for unit in ufw firewalld; do
  systemctl disable -q --now "$unit" 2>/dev/null || true
done
install -d -m 0755 /etc/nftables.d
firewall > /etc/nftables.d/satmux-host.nft
nft -c -f /etc/nftables.d/satmux-host.nft
grep -q 'include "/etc/nftables.d/satmux-host.nft"' /etc/nftables.conf 2>/dev/null \
  || echo 'include "/etc/nftables.d/satmux-host.nft"' >> /etc/nftables.conf
nft -f /etc/nftables.d/satmux-host.nft
systemctl enable -q nftables

# 4. updates on, SSH off unless asked for
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'APT'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT
systemctl enable -q --now unattended-upgrades 2>/dev/null || true
if [ -z "$ssh_from" ]; then
  systemctl disable -q --now ssh.service ssh.socket 2>/dev/null || true
fi
systemctl restart satmux
sleep 2
systemctl is-active -q satmux || die "satmux did not start: journalctl -u satmux"

# 5. profiles: root-only files; shown on this console unless --no-print
cat > /opt/satmux/show-profiles <<'SHOW'
#!/usr/bin/env bash
# Print each device profile (secret: it holds the device key), with a QR code when qrencode is installed.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
for f in /var/lib/satmux/profile-*.txt; do
  [ -f "$f" ] || { echo "no profiles on this relay (a cloud relay: profiles come from the home relay)"; break; }
  n="${f##*/profile-}"; n="${n%.txt}"
  p="$(grep '^profile:' "$f" | cut -d' ' -f2-)"
  echo; echo "== $n"; echo "$p"
  if command -v qrencode >/dev/null; then qrencode -t ansiutf8 "$p"; fi
done
SHOW
chmod 0700 /opt/satmux/show-profiles
echo
echo "relay-vm: done. satmux $(cat /opt/satmux/VERSION), pin $(python3 /opt/satmux/satmux.py pin /var/lib/satmux/cert.pem)"
sed -i '/^satmux relay/d;/^Log: \/root\/relay-vm.log/d' /etc/issue 2>/dev/null || true
echo "satmux relay $(cat /opt/satmux/VERSION) set up $(date -u +%Y-%m-%dT%H:%MZ)" >> /etc/issue
if [ -n "$bundle" ]; then
  :   # cloud relay: no profiles here
elif [ "${NO_PRINT:-0}" = 1 ]; then
  echo "Profiles not printed (--no-print). On the console: sudo /opt/satmux/show-profiles"
else
  echo "Profiles below are secrets (each holds a device key). Scan or copy, then clear the screen."
  /opt/satmux/show-profiles
fi
