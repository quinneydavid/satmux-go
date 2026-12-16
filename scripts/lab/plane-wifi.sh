#!/usr/bin/env bash
# The plane's Wi-Fi, on a Linux laptop: a hotspot the travel router joins as its uplink, with
# satellite conditions on it. Everything else is real: the router, its client, the phones on it.
#
#   phone ── travel router ══ Plane-WiFi (this laptop's Wi-Fi + tc netem) ══ laptop ── Ethernet ── internet
#
#   sudo scripts/lab/plane-wifi.sh up [--ssid Plane-WiFi] [--password satmux-lab | --open] [--wifi wlan0]
#                                     [--band bg|a] [--channel N]   # 2.4 GHz (bg, the default) or 5 GHz (a)
#   sudo scripts/lab/plane-wifi.sh up --iface enx001122 [--no-nm]   # a cable or an already configured interface
#   sudo scripts/lab/plane-wifi.sh set geo|leo|busy|clear|outage
#   sudo scripts/lab/plane-wifi.sh scenario flight|leo|cabin       # timed run through conditions (Ctrl-C stops)
#   sudo scripts/lab/plane-wifi.sh scenario matrix                 # one fixed 19-minute timetable from the
#                                     next whole minute: clear 3, geo 3, leo 3, busy 3, outage 1, clear 2,
#                                     login page 2, clear 2; each step printed with its Unix time
#   sudo scripts/lab/plane-wifi.sh block 8444 | unblock            # a cabin that allows only some ports
#   sudo scripts/lab/plane-wifi.sh flaky443 on|off                 # a proxy that resets long 443 connections
#   sudo scripts/lab/plane-wifi.sh portal on|off                   # a login page before anything works:
#                                     until Connect, only DHCP, DNS and the page on port 80 get through
#   sudo scripts/lab/plane-wifi.sh portal airline [--minutes N] [--https reject|redirect]
#                                     [--dns open|hijack] [--garden a.com,b.com]
#                                     # an airline's: seat, last name and plan before anything works.
#                                     Sessions by MAC address (the router signs in for all behind it),
#                                     ending after N minutes; HTTPS to the walled garden only; every
#                                     web page (Apple's and Android's checks too) shows the form;
#                                     hijack: DNS answers point at the page; redirect: HTTPS gets a
#                                     self-signed certificate. "Messaging" reaches a few chat services
#   sudo scripts/lab/plane-wifi.sh portal krisflyer [--minutes N] [--dns open|hijack]
#                                     [--mode form|seat|spa] [--switch] [--garden a.com,b.com]
#                                     # HTTPS portal with KrisFlyer number + password (form),
#                                     seat + last name (seat), or JS fetch JSON SPA (spa), session
#                                     cookie, rotating CSRF token, optional second "switch device"
#                                     step (--switch); sessions expire after N minutes (default 3)
#   sudo scripts/lab/plane-wifi.sh portal status | kick <mac|all>  # sessions and time left | end them
#   sudo scripts/lab/plane-wifi.sh scenario walled                 # airline page, 3-minute sessions: sign in,
#                                     run out, sign in again; three rounds
#   sudo scripts/lab/plane-wifi.sh status | down
#   scripts/lab/plane-wifi.sh record [minutes] > flight.csv        # on a real flight: round trips and loss
#   sudo scripts/lab/plane-wifi.sh replay flight.csv               # play a recorded flight back
#
# Profiles (round trip, loss, down/up):
#   geo     600 ms ±40, 1% in bursts, 8/2 Mbit (Viasat, Inmarsat GX: a geostationary satellite)
#   leo     45 ms ±10, 0.3%, 50/10 Mbit (Starlink); `scenario leo` adds the 15 s handover spikes
#   busy    650 ms ±60, 2%, 2/0.5 Mbit (a full cabin at dinner)
#   clear   nothing added (baseline)
#   outage  everything lost
#
# Traffic between this laptop and the router (SSH, the router page) is never delayed, so the
# session driving the test keeps a fast link to the router. What the router sends to and gets from
# the internet crosses the "satellite", and so do DNS answers from the laptop's resolver.
# Built-in Wi-Fi often cannot run a hotspot reliably (Apple Silicon's Broadcom chip under Asahi
# fails): use a USB adapter with AP mode (MT7610U, MT7612U, MT7921U) with --wifi <device>.
#
# Most cabins are open networks on 2.4 GHz with a login page: `up --open` and `portal on`.
#
# Needs: root, iproute2 (tc), iptables, ipset, python3; NetworkManager (nmcli) for the hotspot;
# openssl for portal airline --https redirect; conntrack (conntrack-tools) so a sign-in takes effect at once.
# The laptop needs another way to the internet (Ethernet): its Wi-Fi card becomes the plane.
# A host firewall must let the plane interface reach the laptop and be forwarded out; with UFW
# (replace wlan0 with the plane interface, e.g. a USB adapter's wlx… name or the --iface cable):
#   sudo ufw allow in on wlan0 to any port 67 proto udp     # DHCP
#   sudo ufw allow in on wlan0 to any port 53               # DNS
#   sudo ufw allow in on wlan0 to any port 8090 proto tcp   # the login page
#   sudo ufw allow in on wlan0 to any port 8443 proto tcp   # portal airline --https redirect
#   sudo ufw allow in on wlan0 to any port 8053:8054 proto udp   # portal airline (its DNS)
#   sudo ufw allow in on wlan0 to any port 8053:8054 proto tcp
#   sudo ufw route allow in on wlan0 out on eth0            # to the internet
# `down` puts everything back (also run it after a crash).
set -euo pipefail

STATE=/run/plane-wifi.env
IFB=ifb-plane
PORTAL_PORT=8090
CON=plane-wifi

die() { echo "plane-wifi: $*" >&2; exit 1; }
need_root() { [ "$(id -u)" = 0 ] || die "run with sudo"; }
load() { [ -f "$STATE" ] || die "not up (run: up)"; # shellcheck disable=SC1090
  . "$STATE"; }

# One-way values: half the round trip each direction.
profile() {
  case "$1" in
    geo)    echo "delay 300ms 20ms distribution normal loss 1% 25%|rate 8mbit|rate 2mbit" ;;
    leo)    echo "delay 22ms 5ms distribution normal loss 0.3%|rate 50mbit|rate 10mbit" ;;
    busy)   echo "delay 325ms 30ms distribution normal loss 2% 25%|rate 2mbit|rate 512kbit" ;;
    clear)  echo "delay 0ms|rate 1gbit|rate 1gbit" ;;
    outage) echo "loss 100%|rate 1gbit|rate 1gbit" ;;
    *) die "unknown profile $1 (geo, leo, busy, clear, outage)" ;;
  esac
}

# netem on band 3 of a prio qdisc; band 1 carries traffic to or from the laptop itself.
shape_dev() {   # dev match(src|dst) laptop_ip
  local dev="$1" dir="$2" ip="$3"
  tc qdisc replace dev "$dev" root handle 1: prio bands 3 priomap 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2
  # DNS from the laptop's resolver crosses the "satellite" like on a plane; the rest of its traffic
  # to and from the router (SSH, the router page) does not
  local port=sport
  [ "$dir" = dst ] && port=dport
  tc filter add dev "$dev" parent 1: protocol ip prio 1 u32 match ip "$dir" "$ip"/32 match ip "$port" 53 0xffff flowid 1:3
  tc filter add dev "$dev" parent 1: protocol ip prio 2 u32 match ip "$dir" "$ip"/32 flowid 1:1
  tc filter add dev "$dev" parent 1: protocol arp prio 3 u32 match u32 0 0 flowid 1:1
  tc qdisc replace dev "$dev" parent 1:3 handle 30: netem delay 0ms
}

apply() {   # profile name, or raw "netem args|down rate|up rate"
  local spec="$1"
  case "$spec" in *"|"*) ;; *) spec="$(profile "$spec")" ;; esac
  local netem="${spec%%|*}" rest="${spec#*|}"
  local down="${rest%%|*}" up="${rest#*|}"
  # shellcheck disable=SC2086
  tc qdisc change dev "$PLANE" parent 1:3 handle 30: netem $netem $down limit 10000
  # shellcheck disable=SC2086
  tc qdisc change dev "$IFB" parent 1:3 handle 30: netem $netem $up limit 10000
}

cmd_up() {
  need_root
  local ssid=Plane-WiFi password=satmux-lab open=0 band=bg channel="" wifi="" iface="" nm=1
  while [ $# -gt 0 ]; do
    case "$1" in
      --ssid) ssid="$2"; shift ;; --password) password="$2"; shift ;; --open) open=1 ;;
      --band) band="$2"; shift ;; --channel) channel="$2"; shift ;;
      --wifi) wifi="$2"; shift ;; --iface) iface="$2"; shift ;; --no-nm) nm=0 ;;
      *) die "unknown option $1" ;;
    esac
    shift
  done
  case "$band" in bg|a) ;; *) die "--band: bg (2.4 GHz) or a (5 GHz)" ;; esac
  case "$channel" in "") ;; *[!0-9]*) die "--channel: a number" ;; esac
  [ -f "$STATE" ] && die "already up (down first)"
  # a failed up leaves nothing behind (the hotspot connection, the ifb device)
  trap '[ -f "$STATE" ] || { nmcli con delete "$CON" >/dev/null 2>&1; ip link del "$IFB" 2>/dev/null; true; }' EXIT
  for t in tc iptables ipset python3; do command -v "$t" >/dev/null || die "$t needed"; done
  if [ -z "$iface" ]; then
    command -v nmcli >/dev/null || die "nmcli needed for the hotspot (or --iface with --no-nm)"
    wifi="${wifi:-$(nmcli -t -f DEVICE,TYPE dev | awk -F: '$2=="wifi"{print $1; exit}')}"
    [ -n "$wifi" ] || die "no Wi-Fi device"
    local ap=(type wifi ifname "$wifi" con-name "$CON" autoconnect no ssid "$ssid"
              802-11-wireless.mode ap 802-11-wireless.band "$band"
              ipv4.method shared ipv6.method disabled)
    [ -n "$channel" ] && ap+=(802-11-wireless.channel "$channel")
    if [ "$open" = 0 ]; then
      [ ${#password} -ge 8 ] || die "--password: at least 8 characters (or --open)"
      ap+=(wifi-sec.key-mgmt wpa-psk wifi-sec.proto rsn wifi-sec.pairwise ccmp wifi-sec.group ccmp
           wifi-sec.psk "$password")
    fi
    nmcli con add "${ap[@]}" >/dev/null
    nmcli con up "$CON" >/dev/null
    iface="$wifi"
  elif [ "$nm" = 1 ] && command -v nmcli >/dev/null; then
    nmcli con add type ethernet ifname "$iface" con-name "$CON" ipv4.method shared ipv6.method disabled >/dev/null
    nmcli con up "$CON" >/dev/null
  fi
  ip link show "$iface" >/dev/null 2>&1 || die "no network interface $iface"
  local ip=""
  for _ in $(seq 1 20); do
    ip="$(ip -4 -o addr show dev "$iface" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1 || true)"
    [ -n "$ip" ] && break
    sleep 0.5
  done
  [ -n "$ip" ] || die "$iface has no IPv4 address"
  printf 'PLANE=%s\nLAPTOP_IP=%s\nSSID=%s\n' "$iface" "$ip" "$ssid" > "$STATE"
  [ "$open" = 1 ] && [ -z "$wifi" ] && echo "(--open applies to the Wi-Fi hotspot, not --iface)"
  PLANE="$iface"
  modprobe ifb 2>/dev/null || true
  ip link add "$IFB" type ifb 2>/dev/null || true
  ip link set "$IFB" up
  shape_dev "$PLANE" src "$ip"          # down: laptop -> router
  shape_dev "$IFB" dst "$ip"            # up: router -> laptop (redirected ingress)
  tc qdisc replace dev "$PLANE" handle ffff: ingress
  tc filter add dev "$PLANE" parent ffff: matchall action mirred egress redirect dev "$IFB"
  iptables -w -N PLANE 2>/dev/null || iptables -w -F PLANE
  iptables -w -C FORWARD -i "$PLANE" -j PLANE 2>/dev/null || iptables -w -I FORWARD 1 -i "$PLANE" -j PLANE
  apply clear
  local how="cable"
  if [ -n "$wifi" ]; then
    how="$band${channel:+ channel $channel}, "
    if [ "$open" = 1 ]; then how+="open"; else how+="WPA2"; fi
  fi
  echo "up: ${SSID:-$ssid} on $PLANE ($how, laptop $ip). Join the router to it, then: set geo"
}

cmd_down() {
  need_root
  # shellcheck disable=SC1090
  [ -f "$STATE" ] && . "$STATE"
  if [ -f "$STATE" ]; then ( cmd_portal off ) >/dev/null 2>&1 || true; fi
  if [ -n "${PLANE:-}" ]; then
    tc qdisc del dev "$PLANE" root 2>/dev/null || true
    tc qdisc del dev "$PLANE" ingress 2>/dev/null || true
    iptables -w -D FORWARD -i "$PLANE" -j PLANE 2>/dev/null || true
  fi
  iptables -w -F PLANE 2>/dev/null || true
  iptables -w -X PLANE 2>/dev/null || true
  ip link del "$IFB" 2>/dev/null || true
  command -v nmcli >/dev/null && nmcli con delete "$CON" >/dev/null 2>&1 || true
  rm -f "$STATE"
  echo "down: everything back as it was"
}

cmd_set() { need_root; load; apply "$1"; echo "now: $1"; }

cmd_block() {
  need_root; load
  iptables -w -A PLANE -p tcp --dport "$1" -j REJECT --reject-with tcp-reset
  echo "port $1 blocked"
}

cmd_unblock() {
  need_root; load
  local blocks='--dport [0-9]+ -j REJECT --reject-with tcp-reset$'
  while grep -Eq -- "$blocks" <<< "$(iptables -w -S PLANE)"; do
    rule="$(iptables -w -S PLANE | grep -E -- "$blocks" | grep -v statistic | head -1 | sed 's/^-A /-D /')"
    [ -n "$rule" ] || break
    # shellcheck disable=SC2086
    iptables -w $rule
  done
  echo "ports open"
}

cmd_flaky443() {
  need_root; load
  local rule=(PLANE -p tcp --dport 443 -m conntrack --ctstate ESTABLISHED -m statistic --mode random
              --probability 0.0005 -j REJECT --reject-with tcp-reset)
  case "${1:-on}" in
    on) iptables -w -A "${rule[@]}"; echo "443 connections now get reset now and then" ;;
    off) iptables -w -D "${rule[@]}" 2>/dev/null || true; echo "443 steady" ;;
  esac
}

PORTAL_PY='
import http.server, subprocess, sys
PAGE = b"""<!doctype html><meta name=viewport content="width=device-width"><title>Plane Wi-Fi</title>
<body style="font-family:-apple-system,sans-serif;text-align:center;padding:3em">
<h2>Plane Wi-Fi</h2><form method=post action=/accept><button style="font-size:1.2em">Connect</button></form>"""
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, code, body=b"", loc=None):
        self.send_response(code)
        if loc: self.send_header("Location", loc)
        self.send_header("Content-Type", "text/html"); self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def do_GET(self): self.reply(200, PAGE)
    def do_POST(self):
        subprocess.run(["ipset", "-exist", "add", "plane_ok", self.client_address[0]])
        self.reply(302, loc="http://captive.apple.com/")
http.server.ThreadingHTTPServer((sys.argv[1], int(sys.argv[2])), H).serve_forever()
'

# The airline login page (portal airline): a form, sessions by MAC address, a walled garden.
airline_py() {
  cat <<'PY'
import html, http.server, os, re, socket, socketserver, ssl, struct, subprocess, sys, threading, time, urllib.parse

IP = os.environ["PORTAL_IP"]
HTTP_PORT = int(os.environ["PORTAL_PORT"])
TLS_PORT = int(os.environ.get("PORTAL_TLS_PORT") or 0)
DNS_PORT = int(os.environ["PORTAL_DNS_PORT"])
MINUTES = int(os.environ.get("PORTAL_MINUTES") or 0)
GARDEN = [d.strip(".").lower() for d in os.environ.get("PORTAL_GARDEN", "").split(",") if d.strip(".")]
MESSAGING = [d.strip(".").lower() for d in os.environ.get("PORTAL_MESSAGING", "").split(",") if d.strip(".")]
HIJACK = os.environ.get("PORTAL_HIJACK") == "1"
UPSTREAM = os.environ.get("PORTAL_UPSTREAM") or IP
LOG = os.environ.get("PORTAL_LOG", "/run/plane-wifi-portal.log")
PLANS = {"msg": "Messaging", "hour": "1 Hour", "flight": "Full Flight"}
ROW_SEAT = re.compile(r"^([1-9][0-9]?)([A-HJK])$")
NAME = re.compile(r"^[A-Za-z][A-Za-z' -]{0,39}$")


def log(line):
    with open(LOG, "a") as f:
        f.write("%d %s\n" % (time.time(), line))


def mac_of(ip):
    out = subprocess.run(["ip", "neigh", "show", ip], capture_output=True, text=True).stdout
    m = re.search(r"lladdr ([0-9a-f:]{17})", out)
    return m.group(1) if m else None


STYLE = """<style>
body{margin:0;font-family:-apple-system,system-ui,sans-serif;background:#f2f2f7;color:#1c1c1e}
.card{max-width:340px;margin:12vh auto;background:#fff;border-radius:14px;padding:28px 24px;box-shadow:0 1px 3px #0002}
h1{font-size:22px;margin:0 0 20px;text-align:center}label{display:block;font-size:13px;color:#6e6e73;margin:14px 0 6px}
input[type=text]{width:100%;box-sizing:border-box;font-size:17px;padding:10px 12px;border:1px solid #d1d1d6;border-radius:10px}
.plan{display:flex;align-items:center;gap:10px;padding:10px 0;font-size:17px;border-bottom:1px solid #eee}
button{width:100%;margin-top:22px;font-size:17px;padding:12px;border:0;border-radius:10px;background:#0a84ff;color:#fff}
.err{color:#d70015;font-size:15px;margin-top:14px;text-align:center}.d{color:#6e6e73;text-align:center}
</style>"""


def form(err="", seat="", last="", plan=""):
    plans = "".join(
        '<label class=plan><input type=radio name=plan value=%s%s> %s</label>' % (k, " checked" if k == plan else "", v)
        for k, v in PLANS.items())
    return ("""<!doctype html><meta name=viewport content="width=device-width"><title>Plane Wi-Fi</title>%s
<div class=card><h1>Plane Wi-Fi</h1><form method=post action=/connect>
<label>Seat</label><input type=text name=seat value="%s" placeholder="32A" autocapitalize=characters>
<label>Last Name</label><input type=text name=last value="%s">
<label>Plan</label>%s%s<button>Connect</button></form></div>""" % (
        STYLE, html.escape(seat), html.escape(last), plans, '<div class=err>%s</div>' % err if err else "")).encode()


def done(seat, plan, left):
    when = "Until landing" if not left else "%d min left" % max(1, left // 60)
    return ("""<!doctype html><meta name=viewport content="width=device-width"><title>Plane Wi-Fi</title>%s
<div class=card><h1>Connected</h1><p class=d>Seat %s · %s</p><p class=d>%s</p></div>""" % (
        STYLE, html.escape(seat), PLANS.get(plan, ""), when)).encode()


class Web(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, body=b"", loc=None):
        self.send_response(code)
        if loc:
            self.send_header("Location", loc)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        if host != IP or self.path not in ("/", ""):
            return self.reply(302, loc="http://%s:%d/" % (IP, HTTP_PORT))   # a probe or any site: the portal
        self.reply(200, form())

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        f = {k: v[0].strip() for k, v in urllib.parse.parse_qs(self.rfile.read(min(n, 4096)).decode(errors="replace")).items()}
        seat, last, plan = f.get("seat", "").upper(), f.get("last", ""), f.get("plan", "")
        err = ("Enter your seat, like 32A." if not ROW_SEAT.match(seat) else
               "Enter your last name." if not NAME.match(last) else
               "Choose a plan." if plan not in PLANS else "")
        mac = None if err else mac_of(self.client_address[0])
        if not err and not mac:
            err = "Can't find your device. Try again."
        if err:
            return self.reply(200, form(err, seat, last, plan))
        secs = MINUTES * 60 if MINUTES else (3600 if plan == "hour" else 0)
        target = "plane_msg" if plan == "msg" else "plane_ok"
        for s in ("plane_ok", "plane_msg"):
            subprocess.run(["ipset", "-exist", "del", s, mac], capture_output=True)
        subprocess.run(["ipset", "-exist", "add", target, mac, "timeout", str(secs)], check=True)
        # flows opened before sign-in (DNS to the hijacking resolver, port 80 to this page) keep their
        # NAT until they time out: forget them so the device is online at once
        try:
            subprocess.run(["conntrack", "-D", "-s", self.client_address[0]], capture_output=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            pass
        log("signin %s %s seat=%s plan=%s seconds=%d" % (mac, self.client_address[0], seat, plan, secs))
        self.reply(200, done(seat, plan, secs))


class TlsRedirect(Web):
    def do_GET(self):
        self.reply(302, loc="http://%s:%d/" % (IP, HTTP_PORT))

    do_POST = do_GET


def under(name, domains):
    name = name.lower().strip(".")
    return any(name == g or name.endswith("." + g) for g in domains)


def in_garden(name):
    return under(name, GARDEN)


def skip_name(pkt, i):
    while True:
        n = pkt[i]
        if n == 0:
            return i + 1
        if n & 0xC0 == 0xC0:
            return i + 2
        i += n + 1


def addresses(reply):
    """The A records in a DNS reply."""
    out = []
    try:
        an = struct.unpack("!H", reply[6:8])[0]
        i = skip_name(reply, 12) + 4
        for _ in range(an):
            i = skip_name(reply, i)
            rtype, _, _, rdlen = struct.unpack("!HHIH", reply[i:i + 10])
            i += 10
            if rtype == 1 and rdlen == 4:
                out.append(socket.inet_ntoa(reply[i:i + 4]))
            i += rdlen
    except (IndexError, struct.error):
        pass
    return out


def forward(pkt, name):
    """The real answer from upstream; addresses of garden and messaging names join their lists, since
    CDNs hand out different addresses than the ones resolved at start."""
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(3)
    try:
        u.sendto(pkt, (UPSTREAM, 53))
        reply = u.recv(4096)
    except OSError:
        return None
    finally:
        u.close()
    for domains, ipset_name in ((GARDEN, "plane_garden"), (MESSAGING, "plane_msgnet")):
        if under(name, domains):
            for a in addresses(reply):
                subprocess.run(["ipset", "-exist", "add", ipset_name, a], capture_output=True)
    return reply


def qname(pkt):
    i, labels = 12, []
    while pkt[i]:
        labels.append(pkt[i + 1:i + 1 + pkt[i]].decode(errors="replace"))
        i += pkt[i] + 1
    qtype = struct.unpack("!H", pkt[i + 1:i + 3])[0]
    return ".".join(labels), qtype, i + 5


def answer(pkt, hijack):
    """Garden names (and everything when not hijacking): the real answer. Otherwise: the portal's address."""
    try:
        name, qtype, end = qname(pkt)
    except (IndexError, struct.error):
        return None
    if not hijack or in_garden(name):
        return forward(pkt, name)
    head = pkt[:2] + b"\x81\x80" + pkt[4:6] + (b"\x00\x01" if qtype == 1 else b"\x00\x00") + b"\x00\x00\x00\x00"
    body = pkt[12:end]
    if qtype == 1:
        body += b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x0a\x00\x04" + socket.inet_aton(IP)
    return head + body


class Dns(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        a = answer(data, self.server.hijack)
        if a:
            sock.sendto(a, self.client_address)


class DnsTcp(socketserver.StreamRequestHandler):
    def handle(self):
        head = self.rfile.read(2)
        if len(head) < 2:
            return
        a = answer(self.rfile.read(struct.unpack("!H", head)[0]), self.server.hijack)
        if a:
            self.wfile.write(struct.pack("!H", len(a)) + a)


class TU(socketserver.ThreadingMixIn, socketserver.UDPServer):
    allow_reuse_address = True


class TT(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


servers = [http.server.ThreadingHTTPServer((IP, HTTP_PORT), Web)]
if TLS_PORT:
    t = http.server.ThreadingHTTPServer((IP, TLS_PORT), TlsRedirect)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(os.environ["PORTAL_CERT"], os.environ["PORTAL_KEY"])
    # the handshake runs in each request's own thread: a client that never sends a ClientHello
    # can't stall the others
    t.socket = ctx.wrap_socket(t.socket, server_side=True, do_handshake_on_connect=False)
    servers.append(t)
# DNS_PORT: hijacking (or plain, without --dns hijack) for devices not signed in; DNS_PORT + 1: plain, for
# the messaging plan. Both put the addresses of garden and messaging names on their lists.
for port, hijack in ((DNS_PORT, HIJACK), (DNS_PORT + 1, False)):
    for cls, handler in ((TU, Dns), (TT, DnsTcp)):
        srv = cls((IP, port), handler)
        srv.hijack = hijack
        servers.append(srv)
for s in servers[1:]:
    threading.Thread(target=s.serve_forever, daemon=True).start()
log("portal up on %s:%d" % (IP, HTTP_PORT))
servers[0].serve_forever()
PY
}

# HTTPS airline-portal variants (portal krisflyer): HTTP redirects to HTTPS, form (member+password),
# seat (seat+last name), or spa (page JS posts JSON via fetch), with session cookie, rotating CSRF
# token, optional second "switch device" step, and MAC session expiring after N minutes.
krisflyer_py() {
  cat <<'PY'
import html, http.server, json, os, re, secrets, socket, socketserver, ssl, struct, subprocess, threading, time, urllib.parse

IP = os.environ["PORTAL_IP"]
HOST = os.environ.get("PORTAL_HOST") or "portal.example.com"
HTTP_PORT = int(os.environ["PORTAL_PORT"])
TLS_PORT = int(os.environ["PORTAL_TLS_PORT"])
DNS_PORT = int(os.environ["PORTAL_DNS_PORT"])
MINUTES = int(os.environ.get("PORTAL_MINUTES") or 3)
MODE = os.environ.get("PORTAL_MODE") or "form"
if MODE == "json":
    MODE = "spa"
SWITCH_STEP = os.environ.get("PORTAL_SWITCH") == "1"
GARDEN = [d.strip(".").lower() for d in os.environ.get("PORTAL_GARDEN", "").split(",") if d.strip(".")]
HIJACK = os.environ.get("PORTAL_HIJACK") == "1"
UPSTREAM = os.environ.get("PORTAL_UPSTREAM") or IP
LOG = os.environ.get("PORTAL_LOG", "/run/plane-wifi-signin.log")
MEMBER_RE = re.compile(r"^[A-Za-z0-9]{6,16}$")
SEAT_RE = re.compile(r"^([1-9][0-9]?)([A-HJK])$")
NAME_RE = re.compile(r"^[A-Za-z][A-Za-z' -]{0,39}$")
TOKENS = {}
SWITCH_TOKENS = {}
LOCK = threading.Lock()


def log(line):
    with open(LOG, "a") as f:
        f.write("%d %s\n" % (time.time(), line))


def mac_of(ip):
    out = subprocess.run(["ip", "neigh", "show", ip], capture_output=True, text=True).stdout
    m = re.search(r"lladdr ([0-9a-f:]{17})", out)
    return m.group(1) if m else None


STYLE = """<style>
body{margin:0;font-family:-apple-system,system-ui,sans-serif;background:#f2f2f7;color:#1c1c1e}
.card{max-width:340px;margin:10vh auto;background:#fff;border-radius:14px;padding:28px 24px;box-shadow:0 1px 3px #0002}
h1{font-size:22px;margin:0 0 20px;text-align:center}label{display:block;font-size:13px;color:#6e6e73;margin:14px 0 6px}
input[type=text],input[type=password]{width:100%;box-sizing:border-box;font-size:17px;padding:10px 12px;border:1px solid #d1d1d6;border-radius:10px}
button{width:100%;margin-top:22px;font-size:17px;padding:12px;border:0;border-radius:10px;background:#0a66d6;color:#fff;cursor:pointer}
.err{color:#c62a23;font-size:15px;margin-top:14px;text-align:center}.d{color:#6e6e73;text-align:center}
</style>"""


def issue_token():
    sid = secrets.token_hex(12)
    csrf = secrets.token_hex(16)
    with LOCK:
        TOKENS[sid] = (csrf, time.time() + 300)
        if len(TOKENS) > 256:
            now = time.time()
            for k in [k for k, (_, exp) in TOKENS.items() if exp < now]:
                TOKENS.pop(k, None)
    return sid, csrf


def issue_switch(sid, label):
    tok = secrets.token_hex(16)
    with LOCK:
        SWITCH_TOKENS[sid] = (tok, label, time.time() + 300)
    return tok


def form_page(csrf, err="", v1="", v2=""):
    if MODE == "seat":
        fields = (
            '<label for="seat">Seat Number</label>'
            '<input id="seat" type="text" name="seat" value="%s" placeholder="14A" autocapitalize="characters">'
            '<label for="last_name">Last Name</label>'
            '<input id="last_name" type="text" name="last_name" value="%s" placeholder="Tan">'
            % (html.escape(v1), html.escape(v2))
        )
    else:
        fields = (
            '<label for="member">KrisFlyer Number</label>'
            '<input id="member" type="text" name="member" value="%s" placeholder="8001234567">'
            '<label for="password">Password</label>'
            '<input id="password" type="password" name="password">'
            % html.escape(v1)
        )
    return ("""<!doctype html><head><meta name=viewport content="width=device-width"><title>KrisWorld Wi-Fi</title>%s</head>
<body><div class=card><h1>KrisWorld Wi-Fi</h1><form method="post" action="/auth">
<input type="hidden" name="csrf_token" value="%s">%s%s<button type="submit">Sign In</button></form></div></body>""" % (
        STYLE, html.escape(csrf), fields,
        '<div class="err">%s</div>' % html.escape(err) if err else "",
    )).encode()


def switch_page(switch_token, err=""):
    return ("""<!doctype html><head><meta name=viewport content="width=device-width"><title>KrisWorld Wi-Fi</title>%s</head>
<body><div class=card><h1>Switch Device</h1><p class=d>Another device is signed in with this pass.</p>
<form method="post" action="/switch"><input type="hidden" name="switch_token" value="%s">
<input type="hidden" name="confirm" value="yes">%s<button type="submit">Switch Device</button></form></div></body>""" % (
        STYLE, html.escape(switch_token),
        '<div class="err">%s</div>' % html.escape(err) if err else "",
    )).encode()


def spa_page(csrf):
    return ("""<!doctype html><head><meta name=viewport content="width=device-width">
<meta name="csrf-token" content="%s"><title>KrisWorld Wi-Fi</title>%s</head>
<body><div class=card id=view><h1>KrisWorld Wi-Fi</h1>
<form id=f><label for=seat>Seat Number</label><input id=seat name=seat type=text placeholder="14A">
<label for=last_name>Last Name</label><input id=last_name name=last_name type=text placeholder="Tan">
<div class=err id=err></div><button type=submit>Sign In</button></form></div>
<script>
var tok=document.querySelector('meta[name="csrf-token"]').content;
document.getElementById('f').addEventListener('submit',function(e){
  e.preventDefault();
  fetch('/api/auth',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':tok},
    body:JSON.stringify({seat:document.getElementById('seat').value,last_name:document.getElementById('last_name').value,csrf_token:tok})
  }).then(function(r){return r.json();}).then(function(d){
    if(d.ok){document.getElementById('view').innerHTML='<h1>Connected</h1><p class=d>KrisWorld Wi-Fi</p>';}
    else if(d.switch_required){
      document.getElementById('view').innerHTML='<h1>Switch Device</h1><p class=d>Another device is signed in.</p><button id=sw>Switch Device</button>';
      document.getElementById('sw').onclick=function(){
        fetch('/api/switch',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':tok},
          body:JSON.stringify({confirm:true,switch_token:d.switch_token})
        }).then(function(r){return r.json();}).then(function(d2){
          if(d2.ok)document.getElementById('view').innerHTML='<h1>Connected</h1><p class=d>KrisWorld Wi-Fi</p>';
        });
      };
    }else{document.getElementById('err').textContent=d.error||'Sign-in failed.';}
  });
});
</script></body>""" % (html.escape(csrf), STYLE)).encode()


def done_page(left):
    when = "Until landing" if not left else "%d min left" % max(1, left // 60)
    return ("""<!doctype html><head><meta name=viewport content="width=device-width"><title>KrisWorld Wi-Fi</title>%s</head>
<body><div class=card><h1>Connected</h1><p class=d>KrisWorld Wi-Fi</p><p class=d>%s</p></div></body>""" % (STYLE, when)).encode()


def get_cookie(hdr, name):
    for part in (hdr or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == name:
            return v
    return ""


def grant_access(client_ip, mac, label):
    secs = MINUTES * 60 if MINUTES else 0
    subprocess.run(["ipset", "-exist", "add", "plane_ok", mac, "timeout", str(secs)], check=True)
    try:
        subprocess.run(["conntrack", "-D", "-s", client_ip], capture_output=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        pass
    log("signin %s %s %s seconds=%d" % (mac, client_ip, label, secs))
    return secs


class HttpRedirect(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", "https://%s:%d/login" % (HOST, TLS_PORT))
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_POST = do_GET


class HttpsPortal(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, body=b"", cookie=None, loc=None, ctype="text/html; charset=utf-8"):
        self.send_response(code)
        if loc:
            self.send_header("Location", loc)
        if cookie:
            self.send_header("Set-Cookie", "kw_sid=%s; Path=/; HttpOnly" % cookie)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def reply_json(self, code, doc, cookie=None):
        self.reply(code, json.dumps(doc).encode(), cookie=cookie, ctype="application/json")

    def do_GET(self):
        if self.path not in ("/", "/login"):
            return self.reply(302, loc="https://%s:%d/login" % (HOST, TLS_PORT))
        sid, csrf = issue_token()
        page = spa_page(csrf) if MODE == "spa" else form_page(csrf)
        self.reply(200, page, cookie=sid)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(min(n, 8192)).decode(errors="replace")
        ct = (self.headers.get("Content-Type") or "").lower()
        is_json = "json" in ct or self.path.startswith("/api/")
        if "json" in ct:
            try:
                f = {k: str(v).strip() if k != "password" else str(v) for k, v in json.loads(raw or "{}").items()}
            except ValueError:
                f = {}
        else:
            f = {k: (v[0] if k == "password" else v[0].strip()) for k, v in urllib.parse.parse_qs(raw).items()}
        sid = get_cookie(self.headers.get("Cookie"), "kw_sid")

        # Step 2: Switch Device confirmation
        if self.path in ("/switch", "/api/switch"):
            stoken = f.get("switch_token", "")
            with LOCK:
                expected, label, exp = SWITCH_TOKENS.pop(sid, (None, "", 0))
            if not expected or time.time() > exp or not secrets.compare_digest(stoken, expected):
                if is_json:
                    return self.reply_json(403, {"ok": False, "error": "Switch session expired."})
                nsid, ncsrf = issue_token()
                return self.reply(403, form_page(ncsrf, "Session expired. Try again."), cookie=nsid)
            mac = mac_of(self.client_address[0])
            if not mac:
                if is_json:
                    return self.reply_json(400, {"ok": False, "error": "Can't find your device."})
                return self.reply(200, switch_page(issue_switch(sid, label), "Can't find your device."))
            secs = grant_access(self.client_address[0], mac, label)
            if is_json:
                return self.reply_json(200, {"ok": True, "seconds": secs})
            return self.reply(200, done_page(secs))

        # Step 1: Primary credentials (KrisFlyer or Seat + Last Name)
        csrf = f.get("csrf_token") or self.headers.get("X-CSRF-Token") or ""
        with LOCK:
            expected, exp = TOKENS.pop(sid, (None, 0))
        if not expected or time.time() > exp or not secrets.compare_digest(csrf, expected):
            nsid, ncsrf = issue_token()
            if is_json:
                return self.reply_json(403, {"ok": False, "error": "Session expired.", "csrf_token": ncsrf}, cookie=nsid)
            return self.reply(403, form_page(ncsrf, "Session expired. Try again.", f.get("member", "")), cookie=nsid)

        if MODE in ("seat", "spa"):
            seat, last = f.get("seat", "").upper(), f.get("last_name", "")
            err = ("Enter your seat, like 14A." if not SEAT_RE.match(seat) else
                   "Enter your last name." if not NAME_RE.match(last) else "")
            label = "seat=%s" % seat
            v1, v2 = seat, last
        else:
            member, pw = f.get("member", ""), f.get("password", "")
            err = ("Enter your KrisFlyer number." if not MEMBER_RE.match(member) else
                   "Enter your password." if len(pw) < 4 else "")
            label = "member=****%s" % member[-4:]
            v1, v2 = member, ""

        mac = None if err else mac_of(self.client_address[0])
        if not err and not mac:
            err = "Can't find your device. Try again."
        if err:
            nsid, ncsrf = issue_token()
            if is_json:
                return self.reply_json(400, {"ok": False, "error": err, "csrf_token": ncsrf}, cookie=nsid)
            return self.reply(200, form_page(ncsrf, err, v1, v2), cookie=nsid)

        if SWITCH_STEP:
            stoken = issue_switch(sid, label)
            if is_json:
                return self.reply_json(200, {"ok": False, "switch_required": True, "switch_token": stoken})
            return self.reply(200, switch_page(stoken))

        secs = grant_access(self.client_address[0], mac, label)
        if is_json:
            return self.reply_json(200, {"ok": True, "seconds": secs})
        self.reply(200, done_page(secs))


def under(name, domains):
    name = name.lower().strip(".")
    return any(name == g or name.endswith("." + g) for g in domains)


def skip_name(pkt, i):
    while True:
        n = pkt[i]
        if n == 0:
            return i + 1
        if n & 0xC0 == 0xC0:
            return i + 2
        i += n + 1


def addresses(reply):
    out = []
    try:
        an = struct.unpack("!H", reply[6:8])[0]
        i = skip_name(reply, 12) + 4
        for _ in range(an):
            i = skip_name(reply, i)
            rtype, _, _, rdlen = struct.unpack("!HHIH", reply[i:i + 10])
            i += 10
            if rtype == 1 and rdlen == 4:
                out.append(socket.inet_ntoa(reply[i:i + 4]))
            i += rdlen
    except (IndexError, struct.error):
        pass
    return out


def forward(pkt, name):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(3)
    try:
        u.sendto(pkt, (UPSTREAM, 53))
        reply = u.recv(4096)
    except OSError:
        return None
    finally:
        u.close()
    if under(name, GARDEN):
        for a in addresses(reply):
            subprocess.run(["ipset", "-exist", "add", "plane_garden", a], capture_output=True)
    return reply


def qname(pkt):
    i, labels = 12, []
    while pkt[i]:
        labels.append(pkt[i + 1:i + 1 + pkt[i]].decode(errors="replace"))
        i += pkt[i] + 1
    qtype = struct.unpack("!H", pkt[i + 1:i + 3])[0]
    return ".".join(labels), qtype, i + 5


def answer(pkt, hijack):
    try:
        name, qtype, end = qname(pkt)
    except (IndexError, struct.error):
        return None
    # Always resolve the portal's own hostname to this server so clients reach it over TLS
    if name.lower().strip(".") != HOST.lower() and (not hijack or under(name, GARDEN)):
        return forward(pkt, name)
    head = pkt[:2] + b"\x81\x80" + pkt[4:6] + (b"\x00\x01" if qtype == 1 else b"\x00\x00") + b"\x00\x00\x00\x00"
    body = pkt[12:end]
    if qtype == 1:
        body += b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x0a\x00\x04" + socket.inet_aton(IP)
    return head + body


class Dns(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        a = answer(data, HIJACK)
        if a:
            sock.sendto(a, self.client_address)


class DnsTcp(socketserver.StreamRequestHandler):
    def handle(self):
        head = self.rfile.read(2)
        if len(head) < 2:
            return
        a = answer(self.rfile.read(struct.unpack("!H", head)[0]), HIJACK)
        if a:
            self.wfile.write(struct.pack("!H", len(a)) + a)


class TU(socketserver.ThreadingMixIn, socketserver.UDPServer):
    allow_reuse_address = True


class TT(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


http_srv = http.server.ThreadingHTTPServer((IP, HTTP_PORT), HttpRedirect)
tls_srv = http.server.ThreadingHTTPServer((IP, TLS_PORT), HttpsPortal)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(os.environ["PORTAL_CERT"], os.environ["PORTAL_KEY"])
tls_srv.socket = ctx.wrap_socket(tls_srv.socket, server_side=True, do_handshake_on_connect=False)
servers = [http_srv, tls_srv, TU((IP, DNS_PORT), Dns), TT((IP, DNS_PORT), DnsTcp)]
for s in servers[1:]:
    threading.Thread(target=s.serve_forever, daemon=True).start()
log("krisflyer portal up on http://%s:%d -> https://%s:%d/login (mode=%s, switch=%s, minutes=%d)" % (
    IP, HTTP_PORT, HOST, TLS_PORT, MODE, int(SWITCH_STEP), MINUTES))
servers[0].serve_forever()
PY
}

PORTAL_ENV=/run/plane-wifi-portal.env
PORTAL_DIR=/run/plane-wifi-portal
SIGNIN_LOG=/run/plane-wifi-signin.log
PORTAL_TLS_PORT=8443
PORTAL_DNS_PORT=8053
GARDEN_DEFAULT=captive.apple.com,connectivitycheck.gstatic.com
# what the free messaging plan reaches (HTTPS only), besides the walled garden
MESSAGING=web.whatsapp.com,g.whatsapp.net,mmg.whatsapp.net,api.telegram.org,courier.push.apple.com

portal_mode() { [ -f "$PORTAL_ENV" ] && sed -n 's/^MODE=//p' "$PORTAL_ENV" || true; }
resolve4() { getent ahostsv4 "$1" 2>/dev/null | awk '{print $1}' | sort -u || true; }
wait_listen() { for _ in $(seq 1 25); do (exec 3<>"/dev/tcp/$LAPTOP_IP/$1") 2>/dev/null && return 0; sleep 0.2; done; return 1; }

portal_simple_on() {
  [ -z "$(portal_mode)" ] || die "a login page is already on: portal off first"
  ipset -exist create plane_ok hash:ip timeout 0
  iptables -w -t nat -I PREROUTING 1 -i "$PLANE" -p tcp --dport 80 -m set ! --match-set plane_ok src \
    -j DNAT --to-destination "$LAPTOP_IP:$PORTAL_PORT"
  # anything forwarded before Connect is refused: TCP with a reset, the rest with ICMP
  iptables -w -I PLANE 1 -m set ! --match-set plane_ok src -j REJECT
  iptables -w -I PLANE 1 -p tcp -m set ! --match-set plane_ok src -j REJECT --reject-with tcp-reset
  iptables -w -I PLANE 1 -p udp --dport 53 -j RETURN    # cabins answer DNS before login
  iptables -w -I PLANE 1 -p tcp --dport 53 -j RETURN
  nohup python3 -c "$PORTAL_PY" "$LAPTOP_IP" "$PORTAL_PORT" >/run/plane-wifi-portal.log 2>&1 &
  echo $! > /run/plane-wifi-portal.pid
  echo "MODE=simple" > "$PORTAL_ENV"
  wait_listen "$PORTAL_PORT" || true
  echo "login page on: devices behind the router see it until someone taps Connect"
}

portal_airline_on() {
  local minutes=0 https=reject dns=open garden="$GARDEN_DEFAULT" d a
  while [ $# -gt 0 ]; do
    case "$1" in
      --minutes) minutes="${2:-}"; shift ;; --https) https="${2:-}"; shift ;;
      --dns) dns="${2:-}"; shift ;; --garden) garden="$garden,${2:-}"; shift ;;
      *) die "unknown option $1" ;;
    esac
    shift
  done
  case "$minutes" in ""|*[!0-9]*) die "--minutes: a number" ;; esac
  case "$https" in reject|redirect) ;; *) die "--https: reject or redirect" ;; esac
  case "$dns" in open|hijack) ;; *) die "--dns: open or hijack" ;; esac
  [ -z "$(portal_mode)" ] || die "a login page is already on: portal off first"
  # sessions are kept by MAC address, as cabins do: a router signs in once for everything behind it
  ipset -exist create plane_ok hash:mac timeout 0
  ipset -exist create plane_msg hash:mac timeout 0
  ipset -exist create plane_garden hash:ip
  ipset -exist create plane_msgnet hash:ip
  for d in ${garden//,/ }; do for a in $(resolve4 "$d"); do ipset -exist add plane_garden "$a"; done; done
  for d in ${MESSAGING//,/ }; do for a in $(resolve4 "$d"); do ipset -exist add plane_msgnet "$a"; done; done
  # forwarded before sign-in: DNS, HTTPS to the walled garden (and the messaging plan's list), nothing else
  iptables -w -N PLANE_PORTAL 2>/dev/null || iptables -w -F PLANE_PORTAL
  iptables -w -A PLANE_PORTAL -p udp --dport 53 -j RETURN
  iptables -w -A PLANE_PORTAL -p tcp --dport 53 -j RETURN
  iptables -w -A PLANE_PORTAL -m set --match-set plane_ok src -j RETURN
  iptables -w -A PLANE_PORTAL -p tcp --dport 443 -m set --match-set plane_garden dst -j RETURN
  iptables -w -A PLANE_PORTAL -p tcp --dport 443 -m set --match-set plane_msg src -m set --match-set plane_msgnet dst -j RETURN
  iptables -w -A PLANE_PORTAL -p tcp -j REJECT --reject-with tcp-reset
  iptables -w -A PLANE_PORTAL -j REJECT
  iptables -w -I PLANE 1 -j PLANE_PORTAL
  # new connections before sign-in: every web page is the portal (Apple's and Android's probes too)
  iptables -w -t nat -N PLANE_PORTAL_NAT 2>/dev/null || iptables -w -t nat -F PLANE_PORTAL_NAT
  iptables -w -t nat -A PLANE_PORTAL_NAT -m set --match-set plane_ok src -j RETURN
  iptables -w -t nat -A PLANE_PORTAL_NAT -p tcp --dport 80 -j DNAT --to-destination "$LAPTOP_IP:$PORTAL_PORT"
  local tls_port=""
  if [ "$https" = redirect ]; then
    command -v openssl >/dev/null || die "openssl needed for --https redirect"
    mkdir -p "$PORTAL_DIR"
    openssl req -x509 -newkey rsa:2048 -nodes -days 3 -subj "/CN=Plane Wi-Fi" \
      -keyout "$PORTAL_DIR/key.pem" -out "$PORTAL_DIR/cert.pem" >/dev/null 2>&1 || die "openssl failed"
    iptables -w -t nat -A PLANE_PORTAL_NAT -p tcp --dport 443 -m set --match-set plane_msg src \
      -m set --match-set plane_msgnet dst -j RETURN
    iptables -w -t nat -A PLANE_PORTAL_NAT -p tcp --dport 443 -m set ! --match-set plane_garden dst \
      -j DNAT --to-destination "$LAPTOP_IP:$PORTAL_TLS_PORT"
    tls_port=$PORTAL_TLS_PORT
  fi
  # DNS before sign-in goes to the page's own resolver: it answers with the page's address (hijack) or
  # the real one, and learns the addresses of garden and messaging names as devices look them up
  local p
  for p in udp tcp; do
    iptables -w -t nat -A PLANE_PORTAL_NAT -p "$p" --dport 53 -m set --match-set plane_msg src \
      -j DNAT --to-destination "$LAPTOP_IP:$(( PORTAL_DNS_PORT + 1 ))"
    iptables -w -t nat -A PLANE_PORTAL_NAT -p "$p" --dport 53 -j DNAT --to-destination "$LAPTOP_IP:$PORTAL_DNS_PORT"
  done
  iptables -w -t nat -I PREROUTING 1 -i "$PLANE" -j PLANE_PORTAL_NAT
  : > "$SIGNIN_LOG"
  local hijack=0
  [ "$dns" = hijack ] && hijack=1
  PORTAL_IP="$LAPTOP_IP" PORTAL_PORT="$PORTAL_PORT" PORTAL_TLS_PORT="$tls_port" PORTAL_DNS_PORT="$PORTAL_DNS_PORT" \
    PORTAL_HIJACK="$hijack" PORTAL_MINUTES="$minutes" PORTAL_GARDEN="$garden" PORTAL_MESSAGING="$MESSAGING" \
    PORTAL_LOG="$SIGNIN_LOG" \
    PORTAL_CERT="$PORTAL_DIR/cert.pem" PORTAL_KEY="$PORTAL_DIR/key.pem" \
    nohup python3 -c "$(airline_py)" >/run/plane-wifi-portal.log 2>&1 &
  echo $! > /run/plane-wifi-portal.pid
  printf 'MODE=airline\nMINUTES=%s\nHTTPS=%s\nDNS=%s\n' "$minutes" "$https" "$dns" > "$PORTAL_ENV"
  wait_listen "$PORTAL_PORT" || die "the login page did not start (see /run/plane-wifi-portal.log)"
  local len="until landing"
  [ "$minutes" = 0 ] || len="$minutes min"
  echo "airline login page on: seat and name first; sessions $len, HTTPS $https, DNS $dns"
}

portal_krisflyer_on() {
  local minutes=3 dns=open mode=form switch_step=0 garden="$GARDEN_DEFAULT" host=portal.example.com d a
  while [ $# -gt 0 ]; do
    case "$1" in
      --minutes) minutes="${2:-}"; shift ;; --dns) dns="${2:-}"; shift ;;
      --mode) mode="${2:-}"; shift ;; --switch) switch_step=1 ;;
      --garden) garden="$garden,${2:-}"; shift ;;
      *) die "unknown option $1" ;;
    esac
    shift
  done
  case "$minutes" in ""|*[!0-9]*) die "--minutes: a number" ;; esac
  case "$dns" in open|hijack) ;; *) die "--dns: open or hijack" ;; esac
  case "$mode" in form|seat|spa|json) ;; *) die "--mode: form, seat, or spa" ;; esac
  [ -z "$(portal_mode)" ] || die "a login page is already on: portal off first"
  command -v openssl >/dev/null || die "openssl needed for portal krisflyer"
  ipset -exist create plane_ok hash:mac timeout 0
  ipset -exist create plane_garden hash:ip
  for d in ${garden//,/ }; do for a in $(resolve4 "$d"); do ipset -exist add plane_garden "$a"; done; done
  iptables -w -N PLANE_PORTAL 2>/dev/null || iptables -w -F PLANE_PORTAL
  iptables -w -A PLANE_PORTAL -p udp --dport 53 -j RETURN
  iptables -w -A PLANE_PORTAL -p tcp --dport 53 -j RETURN
  iptables -w -A PLANE_PORTAL -m set --match-set plane_ok src -j RETURN
  iptables -w -A PLANE_PORTAL -p tcp --dport 443 -m set --match-set plane_garden dst -j RETURN
  iptables -w -A PLANE_PORTAL -p tcp -j REJECT --reject-with tcp-reset
  iptables -w -A PLANE_PORTAL -j REJECT
  iptables -w -I PLANE 1 -j PLANE_PORTAL
  mkdir -p "$PORTAL_DIR"
  openssl req -x509 -newkey rsa:2048 -nodes -days 3 -subj "/CN=$host" \
    -keyout "$PORTAL_DIR/key.pem" -out "$PORTAL_DIR/cert.pem" >/dev/null 2>&1 || die "openssl failed"
  iptables -w -t nat -N PLANE_PORTAL_NAT 2>/dev/null || iptables -w -t nat -F PLANE_PORTAL_NAT
  iptables -w -t nat -A PLANE_PORTAL_NAT -m set --match-set plane_ok src -j RETURN
  iptables -w -t nat -A PLANE_PORTAL_NAT -p tcp --dport 80 -j DNAT --to-destination "$LAPTOP_IP:$PORTAL_PORT"
  local p
  for p in udp tcp; do
    iptables -w -t nat -A PLANE_PORTAL_NAT -p "$p" --dport 53 -j DNAT --to-destination "$LAPTOP_IP:$PORTAL_DNS_PORT"
  done
  iptables -w -t nat -I PREROUTING 1 -i "$PLANE" -j PLANE_PORTAL_NAT
  : > "$SIGNIN_LOG"
  local hijack=0
  [ "$dns" = hijack ] && hijack=1
  PORTAL_IP="$LAPTOP_IP" PORTAL_HOST="$host" PORTAL_PORT="$PORTAL_PORT" PORTAL_TLS_PORT="$PORTAL_TLS_PORT" \
    PORTAL_DNS_PORT="$PORTAL_DNS_PORT" PORTAL_HIJACK="$hijack" PORTAL_MINUTES="$minutes" \
    PORTAL_MODE="$mode" PORTAL_SWITCH="$switch_step" PORTAL_GARDEN="$garden" \
    PORTAL_LOG="$SIGNIN_LOG" PORTAL_CERT="$PORTAL_DIR/cert.pem" PORTAL_KEY="$PORTAL_DIR/key.pem" \
    nohup python3 -c "$(krisflyer_py)" >/run/plane-wifi-portal.log 2>&1 &
  echo $! > /run/plane-wifi-portal.pid
  printf 'MODE=krisflyer\nMINUTES=%s\nHTTPS=tls\nDNS=%s\nFORM=%s\nSWITCH=%s\n' "$minutes" "$dns" "$mode" "$switch_step" > "$PORTAL_ENV"
  wait_listen "$PORTAL_PORT" || die "the login page did not start (see /run/plane-wifi-portal.log)"
  wait_listen "$PORTAL_TLS_PORT" || die "the HTTPS login page did not start (see /run/plane-wifi-portal.log)"
  local len="until landing"
  [ "$minutes" = 0 ] || len="$minutes min"
  echo "krisflyer login page on: https://$host:$PORTAL_TLS_PORT/login ($mode${switch_step:+, switch=$switch_step}); sessions $len, DNS $dns"
}

portal_off() {
  [ -f /run/plane-wifi-portal.pid ] && kill "$(cat /run/plane-wifi-portal.pid)" 2>/dev/null || true
  rm -f /run/plane-wifi-portal.pid "$PORTAL_ENV"
  rm -rf "$PORTAL_DIR"
  # the simple page
  iptables -w -t nat -D PREROUTING -i "$PLANE" -p tcp --dport 80 -m set ! --match-set plane_ok src \
    -j DNAT --to-destination "$LAPTOP_IP:$PORTAL_PORT" 2>/dev/null || true
  iptables -w -D PLANE -p tcp -m set ! --match-set plane_ok src -j REJECT --reject-with tcp-reset 2>/dev/null || true
  iptables -w -D PLANE -m set ! --match-set plane_ok src -j REJECT 2>/dev/null || true
  iptables -w -D PLANE -p udp --dport 53 -j RETURN 2>/dev/null || true
  iptables -w -D PLANE -p tcp --dport 53 -j RETURN 2>/dev/null || true
  # the airline page
  while iptables -w -D PLANE -j PLANE_PORTAL 2>/dev/null; do :; done
  iptables -w -F PLANE_PORTAL 2>/dev/null || true
  iptables -w -X PLANE_PORTAL 2>/dev/null || true
  while iptables -w -t nat -D PREROUTING -i "$PLANE" -j PLANE_PORTAL_NAT 2>/dev/null; do :; done
  iptables -w -t nat -F PLANE_PORTAL_NAT 2>/dev/null || true
  iptables -w -t nat -X PLANE_PORTAL_NAT 2>/dev/null || true
  local s
  for s in plane_ok plane_msg plane_garden plane_msgnet; do ipset destroy "$s" 2>/dev/null || true; done
  echo "login page off"
}

portal_status() {
  local mode s mac secs left
  mode="$(portal_mode)"
  [ -n "$mode" ] || { echo "login page off"; return 0; }
  echo "login page: $mode"
  if [ "$mode" = airline ] || [ "$mode" = krisflyer ]; then
    local m len
    m=$(sed -n 's/^MINUTES=//p' "$PORTAL_ENV"); len="$m min"
    [ "$m" = 0 ] && len="until landing"
    echo "  sessions $len, HTTPS $(sed -n 's/^HTTPS=//p' "$PORTAL_ENV"), DNS $(sed -n 's/^DNS=//p' "$PORTAL_ENV")"
  fi
  for s in plane_ok plane_msg; do
    ipset list "$s" 2>/dev/null | sed '1,/^Members:/d' | while read -r mac _ secs; do
      [ -n "$mac" ] || continue
      if [ "${secs:-0}" = 0 ]; then left="until landing"; else left="$(( secs / 60 )) min $(( secs % 60 )) s left"; fi
      if [ "$s" = plane_msg ]; then printf '  %s  messaging  %s\n' "$mac" "$left"
      else printf '  %s  internet  %s\n' "$mac" "$left"; fi
    done
  done
}

portal_kick() {
  local mode; mode="$(portal_mode)"
  [ "$mode" = airline ] || [ "$mode" = krisflyer ] || die "kick works with: portal airline | krisflyer"
  if [ "$1" = all ]; then
    ipset flush plane_ok; ipset flush plane_msg; echo "everyone signed out"
  else
    ipset -exist del plane_ok "$1"; ipset -exist del plane_msg "$1"; echo "$1 signed out"
  fi
  echo "$(date +%s) kick $1" >> "$SIGNIN_LOG"
}

cmd_portal() {
  need_root; load
  case "${1:-on}" in
    on) portal_simple_on ;;
    airline) shift; portal_airline_on "$@" ;;
    krisflyer) shift; portal_krisflyer_on "$@" ;;
    off) portal_off ;;
    status) portal_status ;;
    kick) portal_kick "${2:?portal kick <mac|all>}" ;;
    *) die "portal on|airline|krisflyer|off|status|kick" ;;
  esac
}

say() { printf '%s  %s\n' "$(date +%H:%M:%S)" "$*"; }
mark() { printf '%s %s  %s\n' "$(date +%s)" "$(date +%H:%M:%S)" "$*"; }   # Unix time first, for CSVs

cmd_scenario() {
  need_root; load
  trap 'apply clear; say "stopped: clear"; exit 0' INT TERM
  case "${1:-flight}" in
    flight)   # a geostationary flight: steady, a dinner rush, a handover gap between beams, a blocked port
      while :; do
        apply geo; say "geo: cruising"; sleep 180
        apply busy; say "busy: dinner service"; sleep 120
        apply outage; say "outage: beam handover"; sleep 30
        apply geo; cmd_block 8444 >/dev/null; say "geo, 8444 blocked"; sleep 120
        cmd_unblock >/dev/null
      done ;;
    leo)      # Starlink: good, with a short spike every 15 s when the satellite changes
      while :; do
        apply leo; sleep 14.5
        apply "delay 60ms 20ms loss 3%|rate 20mbit|rate 5mbit"; sleep 0.5
      done ;;
    cabin)    # the shared beam's speed moves every few minutes
      while :; do
        for r in "8mbit 2mbit" "3mbit 1mbit" "12mbit 3mbit" "1mbit 256kbit" "6mbit 2mbit"; do
          # shellcheck disable=SC2086  # two rates, split on purpose
          set -- $r
          apply "delay 300ms 25ms distribution normal loss 1% 25%|rate $1|rate $2"; say "geo at $1 down, $2 up"
          sleep 90
        done
      done ;;
    matrix)   # the same timetable every run, so passengers' CSVs line up by clock alone
      trap '( cmd_portal off ) >/dev/null 2>&1; apply clear; mark "stopped: clear"; exit 0' INT TERM
      [ -z "$(portal_mode)" ] || die "the login page is on: portal off first"
      mark "matrix: waiting $(( 60 - $(date +%s) % 60 )) s for the whole minute"
      sleep $(( 60 - $(date +%s) % 60 ))
      local step
      for step in clear:3 geo:3 leo:3 busy:3 outage:1 clear:2 portal:2 clear:2; do
        case "${step%%:*}" in
          portal) apply clear; cmd_portal on >/dev/null; mark "portal on (clear underneath) for ${step#*:} min" ;;
          *) ( cmd_portal off ) >/dev/null 2>&1; apply "${step%%:*}"; mark "${step%%:*} for ${step#*:} min" ;;
        esac
        sleep $(( ${step#*:} * 60 ))
      done
      ( cmd_portal off ) >/dev/null 2>&1; apply clear; mark "matrix done: clear" ;;
    walled)   # the airline login page with 3-minute sessions: sign in, run out, sign in again (3 rounds)
      trap '( cmd_portal off ) >/dev/null 2>&1; mark "stopped: login page off"; exit 0' INT TERM
      [ -z "$(portal_mode)" ] || die "the login page is on: portal off first"
      cmd_portal airline --minutes 3 --dns hijack >/dev/null
      mark "walled: login page on, 3-minute sessions, DNS answers point at the page"
      local round seen line mac t0
      for round in 1 2 3; do
        mark "round $round: waiting for a sign-in"
        seen=$(wc -l < "$SIGNIN_LOG")
        line=""
        until [ -n "$line" ]; do
          sleep 1
          line=$(awk -v s="$seen" 'NR > s && / signin / {print; exit}' "$SIGNIN_LOG")
        done
        mac=$(awk '{print $3}' <<< "$line"); t0=$(date +%s)
        mark "signed in: $mac ${line#* seat=}"
        while ipset test plane_ok "$mac" >/dev/null 2>&1 || ipset test plane_msg "$mac" >/dev/null 2>&1; do sleep 2; done
        mark "session over: $mac after $(( $(date +%s) - t0 )) s"
      done
      ( cmd_portal off ) >/dev/null 2>&1; mark "walled done: login page off" ;;
    *) die "unknown scenario $1 (flight, leo, cabin, matrix, walled)" ;;
  esac
}

# On a real flight (no root needed): every second, the round trip and loss to 1.1.1.1.
cmd_record() {
  local minutes="${1:-10}" end
  end=$(( $(date +%s) + minutes * 60 ))
  echo "t,rtt_ms,loss_pct"
  while [ "$(date +%s)" -lt "$end" ]; do
    out="$(ping -n -q -c 5 -i 0.2 -W 2 1.1.1.1 2>/dev/null || true)"
    loss="$(echo "$out" | sed -n 's/.* \([0-9.]*\)% packet loss.*/\1/p')"
    rtt="$(echo "$out" | sed -n 's#.*= [0-9.]*/\([0-9.]*\)/.*#\1#p')"
    echo "$(date +%s),${rtt:-},${loss:-100}"
  done
}

cmd_replay() {
  need_root; load
  [ -f "${1:-}" ] || die "replay <recording.csv>"
  trap 'apply clear; say "stopped: clear"; exit 0' INT TERM
  tail -n +2 "$1" | while IFS=, read -r _t rtt loss; do
    if [ -z "$rtt" ]; then apply outage; else
      half="$(awk -v r="$rtt" 'BEGIN{printf "%d", r/2}')"
      apply "delay ${half}ms 10ms loss ${loss}%|rate 8mbit|rate 2mbit"
    fi
    say "rtt ${rtt:-none} ms, loss ${loss}%"
    sleep 1
  done
  apply clear
}

cmd_status() {
  load
  echo "plane: $PLANE (laptop $LAPTOP_IP)"
  tc -s qdisc show dev "$PLANE" | grep -A1 "netem" | head -2
  tc -s qdisc show dev "$IFB" | grep -A1 "netem" | head -2
  iptables -w -S PLANE | tail -n +2
}

case "${1:-}" in
  up) shift; cmd_up "$@" ;;
  down) cmd_down ;;
  set) cmd_set "${2:?profile}" ;;
  scenario) cmd_scenario "${2:-flight}" ;;
  block) cmd_block "${2:?port}" ;;
  unblock) cmd_unblock ;;
  flaky443) cmd_flaky443 "${2:-on}" ;;
  portal) shift; cmd_portal "$@" ;;
  record) cmd_record "${2:-10}" ;;
  replay) cmd_replay "${2:-}" ;;
  status) cmd_status ;;
  *) sed -n '2,/^set -euo/p' "$0" | sed '$d'; exit 2 ;;
esac
