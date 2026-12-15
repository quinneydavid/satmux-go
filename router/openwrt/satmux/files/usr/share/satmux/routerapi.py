"""Router web app API (/cgi-bin/satmux-api/<path>), the per-minute sampler and the speed test.

Everything that touches the router goes through `Sys` (uci, nft, ubus, files, commands), so the
logic runs and is tested off the router with a fake. Paths: GET state, GET scan, GET diagnostics.txt,
POST <action> with a JSON body. Also run as `routerapi.py sample` (cron, every minute: latency, saved
round trips and Can't Connect), `routerapi.py airplane on|off` (the side switch) and
`routerapi.py speedtest` (started by the speedtest action, detached).
"""
import hashlib
import hmac
import ipaddress
import json
import urllib.parse
import os
import re
import secrets
import shlex
import socket
import ssl
import subprocess
import sys
import time
from urllib.parse import urljoin


def median(xs):   # statistics needs decimal, which OpenWrt's python3-light leaves out
    xs = sorted(xs)
    m = len(xs) // 2
    return xs[m] if len(xs) % 2 else (xs[m - 1] + xs[m]) / 2


def mean(xs):
    xs = list(xs)
    return sum(xs) / len(xs)


STATE_DIR = "/etc/satmux"
TMP = "/tmp"
PROFILE = STATE_DIR + "/profile"
ADMIN = STATE_DIR + "/admin.json"
SPEEDTESTS = STATE_DIR + "/speedtests.json"
SESSIONS = TMP + "/satmux-sessions.json"
STATUS = TMP + "/satmux-status.json"
LATENCY = TMP + "/satmux-latency.json"
DAILY = TMP + "/satmux-daily.json"
ACCT = TMP + "/satmux-acct.json"
UPLINK_CACHE = TMP + "/satmux-uplinks.json"
SPEED_RUN = TMP + "/satmux-speedtest.json"
REACH = TMP + "/satmux-reach.json"   # Satmux Can't Connect: {"state": ok | blocked | direct, ...}
LEASES = TMP + "/dhcp.leases"
NFT_ACCT = "satmux_acct"
# The second network (<name>-home, or <name>-<server>: exits through its exit) keeps the uci name "shared"
# (network.shared, br-shared, firewall zone shared, wireless satmux_shared_*, satmux.shared).
# Product and vendor defaults (not internal addresses): the -home network's fixed subnet, and the LAN
# address GL.iNet routers ship with.
SHARED_NET = "192.168.10.1"
GL_LAN_IP = "192.168.8.1"
# OpenWrt's LAN interface and its DHCP pool (uci sections named "lan", not host names)
LAN_IP, LAN_MASK = "network.lan.ipaddr", "network.lan.netmask"  # gitleaks:allow
DHCP_START, DHCP_LIMIT = "dhcp.lan.start", "dhcp.lan.limit"  # gitleaks:allow
PASS_CHARS = "abcdefghjkmnpqrstuvwxyz23456789"
AP_TXPOWER = 12   # dBm for our own networks: a few rows, not the cabin
SOCKS = ("127.0.0.1", 1080)
SESSION_S = 7 * 86400
UPLINKS = (("wifi", "wifi", "wwan"), ("wifi2", "wifi", "wwan2"), ("phone", "phone", "tethering"), ("ethernet", "ethernet", "wan"))
# The Wi-Fi uplinks: the built-in radios, and a USB Wi-Fi adapter's radio (a second uplink at once)
WIFI_RELOAD = "/usr/libexec/satmux/wifi-reload.sh"   # wifi reload, then our networks checked
GUARD = "/usr/libexec/satmux/guard.sh"   # Can't Connect: block, direct <iface>, off
RELAY_PORTS = (8444, 993, 443)   # tried on the relay before Can't Connect
# uplinks in route-metric order (the one carrying traffic first)
BY_METRIC = (("ethernet", "wan"), ("wifi", "wwan"), ("wifi2", "wwan2"), ("phone", "tethering"))
SSID_MAX = 32
STA = {"wifi": ("satmux_sta", "wwan"), "wifi2": ("satmux_sta2", "wwan2")}
TETHER_DRIVERS = ("ipheth", "rndis_host", "cdc_ether", "cdc_ncm", "huawei_cdc_ncm", "qmi_wwan", "cdc_mbim")


class ApiError(Exception):
    def __init__(self, msg, status=400):
        super().__init__(msg)
        self.status = status


# ---------------------------------------------------------------- the router, behind one class
class Sys:
    def run(self, args, input=None, timeout=20):
        try:
            p = subprocess.run(args, input=input, capture_output=True, text=True, errors="replace", timeout=timeout)
            return p.returncode, p.stdout
        except (OSError, subprocess.TimeoutExpired):
            return 127, ""

    def spawn(self, args):
        subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)

    def read(self, path, default=None):
        try:
            with open(path, encoding="utf-8") as f:
                return f.read()
        except OSError:
            return default

    def write(self, path, text, mode=0o644):
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)

    def now(self):
        return time.time()

    # uci: reads are kept until the next change (each fork costs ~16 ms on the router)
    def uci_show(self, config):
        memo = self.__dict__.setdefault("_uci_memo", {})
        if ("show", config) not in memo:
            rc, out = self.run(["uci", "-q", "show", config])
            memo[("show", config)] = parse_uci_show(out) if rc == 0 else {}
        return memo[("show", config)]

    def uci(self, *args):
        memo = self.__dict__.setdefault("_uci_memo", {})
        if args and args[0] == "get" and args in memo:
            return memo[args]
        rc, out = self.run(["uci", "-q", *args])
        v = out.strip() if rc == 0 else None
        if args and args[0] == "get":
            memo[args] = v
        else:
            memo.clear()
        return v


def parse_uci_show(text):
    """`uci show` lines -> {"config.section": {".type": t, "option": "value" | [list]}}."""
    out = {}
    for line in text.splitlines():
        m = re.match(r"^([\w-]+)\.([\w@\[\]-]+)(?:\.([\w-]+))?=(.*)$", line)
        if not m:
            continue
        cfg, sec, opt, val = m.groups()
        key = f"{cfg}.{sec}"
        try:
            vals = shlex.split(val) or [""]
        except ValueError:
            vals = [val]
        d = out.setdefault(key, {})
        if opt is None:
            d[".type"] = vals[0]
        else:
            d[opt] = vals if len(vals) > 1 else vals[0]
    return out


# ---------------------------------------------------------------- small helpers
def jload(s, path, default):
    try:
        return json.loads(s.read(path) or "")
    except ValueError:
        return default


def net24(ip):
    return ipaddress.ip_network(f"{ip}/24", strict=False)


def valid_ip(v):
    try:
        return str(ipaddress.IPv4Address(str(v).strip()))
    except ValueError:
        return None


def mac_ok(m):
    return bool(re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", str(m).lower()))


def check_pass(v, required=True):
    if not v and not required:
        return
    if not isinstance(v, str) or len(v) < 8:
        raise ApiError("At least 8 characters.")
    if len(v) > 63:
        raise ApiError("At most 63 characters.")


def check_ssid(v):
    if not isinstance(v, str) or not v.strip():
        raise ApiError("Enter a name.")
    if len(v.encode()) > 32:
        raise ApiError("Name too long.")


def guess_kind(name):
    n = (name or "").lower()
    for kind, words in (("phone", ("iphone", "pixel", "galaxy", "android", "phone")), ("tablet", ("ipad", "tab", "kindle")),
                        ("laptop", ("macbook", "laptop", "thinkpad", "-pc", "desktop", "imac", "mac")), ("watch", ("watch",)),
                        ("tv", ("tv", "fire", "roku", "chromecast", "shield"))):
        if any(w in n for w in words):
            return kind
    return "other"


def query_pairs(link):
    """The query of a satmux:// link as [(name, value)], percent-decoded, empty values left out."""
    q = (link or "").strip().partition("?")[2]
    out = []
    for nv in q.split("&"):
        n, eq, v = nv.partition("=")
        if eq and v:
            out.append((urllib.parse.unquote_plus(n), urllib.parse.unquote_plus(v)))
    return out


def port_num(v):
    """A TCP port from text ("8444"), or None."""
    v = v.strip()
    return int(v) if re.fullmatch(r"[0-9]{1,5}", v) and 0 < int(v) < 65536 else None


def profile_relay(link):
    """(host, port) of a satmux:// link's own relay, or None."""
    link = (link or "").strip()
    if not link.startswith("satmux://"):
        return None
    hostport = link[9:].partition("?")[0].rpartition("@")[2]
    if hostport.startswith("["):
        host, _, rest = hostport.partition("]")
        host += "]"
    else:
        host, _, rest = hostport.partition(":")
        rest = ":" + rest
    if host in ("", "]"):
        return None
    return host, port_num(rest[1:]) or 8444


def name_slug(label):
    """A Wi-Fi name part from an exit's name: "Parents’ House" -> "parents-house"."""
    out, sep = "", False
    for c in label:
        if c.isascii() and c.isalnum():
            if sep and out:
                out += "-"
            out += c.lower()
            sep = False
        elif c not in "’'`":
            sep = True
    return out or "server"


def follow_name(base, slug):
    """<main network>-<exit>, the exit cut to fit 32 bytes."""
    room = max(0, SSID_MAX - len(base.encode()) - 1)
    slug = slug[:room].rstrip("-")
    return f"{base}-{slug}" if slug else base


# ---------------------------------------------------------------- the API
class Router:
    def __init__(self, sysobj=None):
        self.s = sysobj or Sys()

    # ---- config
    def opt(self, key, default=None):
        v = self.s.uci("get", key)
        return default if v is None or v == "" else v

    def flag(self, key, default=True):
        v = self.opt(key)
        return default if v is None else v == "1"

    def setup_step(self):
        try:
            return int(self.opt("satmux.main.setup_step", "1"))
        except ValueError:
            return 1

    # ---- identity: serial, default names and the label password
    def serial(self):
        for p in ("/proc/gl-hw-info/device_sn", "/proc/gl-hw-info/device_sn_bak", "/proc/gl-hw-info/device_ddns"):
            v = (self.s.read(p) or "").strip()
            if re.fullmatch(r"[A-Za-z0-9]{6,}", v):
                return v
        mac = (self.s.read("/sys/class/net/eth0/address") or "").strip().replace(":", "")
        return mac.upper() or "0000"

    def suffix(self):
        return re.sub(r"[^A-Za-z0-9]", "", self.serial())[-4:].upper()

    def label_password(self):
        """The Wi-Fi password the router came with (the one on its label): the first access point
        in the stock wireless config, read before setup replaces it."""
        saved = self.opt("satmux.main.label_key")
        if saved:
            return saved
        for name, sec in self.s.uci_show("wireless").items():
            if sec.get(".type") == "wifi-iface" and sec.get("mode") == "ap" and not name.split(".")[1].startswith("satmux_"):
                key = sec.get("key", "")
                if isinstance(key, str) and 8 <= len(key) <= 63:
                    return key
        return ""

    def home_password(self):
        """A new password for the -home network: three groups of four, easy to type (59 bits)."""
        r = secrets.SystemRandom()
        return "-".join("".join(r.choice(PASS_CHARS) for _ in range(4)) for _ in range(3))

    def has_home(self):
        """A home connection: a profile (its own relay is the home relay), unless this build has none."""
        return bool(self.s.read(PROFILE)) and self.flag("satmux.main.home_exit")

    # ---- the second network (uci "shared"): its exit and its name
    def exits(self):
        """Where the second network can exit: Home (the profile's own relay), the servers you run
        (the profile's srv=name:port~pin~label) and the VPNs on them that carry everything
        (vpn=server~id~label~1~cidrs, id "vpn:<id>")."""
        link = self.s.read(PROFILE)
        out = [{"id": "home", "name": "Home"}]
        relay = profile_relay(link)
        servers, vpns = {relay[0]} if relay else set(), []
        for k, v in query_pairs(link):
            if k == "vpn":
                vpns.append(v.split("~"))
            parts = v.split("~", 2)
            if k != "srv" or len(parts) != 3:
                continue
            host, _, port = parts[0].rpartition(":")
            if not host or port_num(port) is None or any(e["id"] == host for e in out):
                continue
            servers.add(host)
            out.append({"id": host, "name": " ".join(parts[2].split()) or host})
        # two fields from the left, two from the right: the label may hold "~"
        for p in vpns:
            if len(p) < 5 or p[-2] != "1" or p[0] not in servers or not re.fullmatch(r"[a-z0-9]{1,16}", p[1]):
                continue
            if any(e["id"] == "vpn:" + p[1] for e in out):
                continue
            out.append({"id": "vpn:" + p[1], "name": " ".join("~".join(p[2:-2]).split()) or "VPN", "vpn": True})
        return out

    def shared_exit(self):
        """The second network's exit: "home", a server's name or "vpn:<id>" (Home when it is gone)."""
        ex = self.opt("satmux.shared.exit", "home")
        return ex if any(e["id"] == ex for e in self.exits()) else "home"

    def main_ssid(self):
        return self.ssids()["home"] or f"satmux-{self.suffix()}"

    def follow_ssid(self, base=None, exit_id=None):
        """The second network's name while it follows its exit: <main network>-<exit>."""
        exit_id = exit_id or self.shared_exit()
        label = next((e["name"] for e in self.exits() if e["id"] == exit_id), "Home")
        return follow_name(base or self.main_ssid(), "home" if exit_id == "home" else name_slug(label))

    def shared_ssid(self):
        if self.opt("satmux.shared.custom_name") == "1":
            return self.ssids()["shared"] or self.follow_ssid()
        return self.follow_ssid()

    def set_shared_ssid(self, ssid):
        w = self.s.uci_show("wireless")
        for r in self.radios():
            if f"wireless.satmux_shared_{r}" in w:
                self.s.uci("set", f"wireless.satmux_shared_{r}.ssid={ssid}")

    # ---- auth: a session cookie plus a per-session token on every change
    def admin(self):
        return jload(self.s, ADMIN, {})

    def set_password(self, pw):
        check_pass(pw)
        salt = secrets.token_hex(16)
        h = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 60000).hex()
        self.s.write(ADMIN, json.dumps({"salt": salt, "hash": h}), 0o600)
        self.s.run(["passwd", "root"], input=f"{pw}\n{pw}\n")

    def password_ok(self, pw):
        a = self.admin()
        if not a:
            return False
        h = hashlib.pbkdf2_hmac("sha256", str(pw).encode(), bytes.fromhex(a["salt"]), 60000).hex()
        return hmac.compare_digest(h, a["hash"])

    def sessions(self):
        now = self.s.now()
        return {k: v for k, v in jload(self.s, SESSIONS, {}).items() if v > now}

    def new_session(self):
        ss = self.sessions()
        tok = secrets.token_urlsafe(24)
        ss[tok] = self.s.now() + SESSION_S
        self.s.write(SESSIONS, json.dumps(ss), 0o600)
        return tok

    def csrf(self, session):
        a = self.admin()
        return hmac.new(bytes.fromhex(a.get("salt", "00")), (session or "setup").encode(), "sha256").hexdigest()[:32]

    def client_network(self, remote):
        lan = self.lan_info()
        try:
            ip = ipaddress.IPv4Address(remote)
        except ValueError:
            return "other"
        if ip in net24(lan["router_ip"]):
            return "home"
        if ip in net24(SHARED_NET):
            return "shared"
        return "other"

    def authorize(self, remote, session, token=None, method="GET"):
        """Raises unless this request may read (GET) or change (POST) the router."""
        if self.client_network(remote) == "shared":
            raise ApiError("Not available on this network.", 403)
        open_setup = self.setup_step() < 4 and not self.admin()
        if not open_setup and session not in self.sessions():
            raise ApiError("Sign in.", 401)
        if method == "POST" and token != self.csrf(session if not open_setup else None):
            raise ApiError("Page expired. Reload and try again.", 403)

    # ---- network
    def lan_info(self):
        ip = self.opt(LAN_IP, GL_LAN_IP)
        if "/" in ip:
            ip = ip.split("/")[0]
        base = str(net24(ip).network_address).rsplit(".", 1)[0]
        start = int(self.opt(DHCP_START, "100"))
        limit = int(self.opt(DHCP_LIMIT, "150"))
        return {"router_ip": ip, "dhcp_start": f"{base}.{start}", "dhcp_end": f"{base}.{min(254, start + limit - 1)}"}

    def ssids(self):
        w = self.s.uci_show("wireless")
        out = {"home": None, "shared": None, "shared_enabled": False, "sta": None, "sta2": None}
        for name, sec in w.items():
            sname = name.split(".")[1]
            if sname.startswith("satmux_home_") and out["home"] is None:
                out["home"] = sec.get("ssid")
            elif sname.startswith("satmux_shared_"):
                out["shared"] = out["shared"] or sec.get("ssid")
                out["shared_enabled"] = out["shared_enabled"] or sec.get("disabled", "0") != "1"
            elif sname == "satmux_sta":
                out["sta"] = sec
            elif sname == "satmux_sta2":
                out["sta2"] = sec
        return out

    def radios(self):
        """The built-in radios (they serve our networks and the main Wi-Fi uplink)."""
        return sorted(n.split(".")[1] for n, s in self.s.uci_show("wireless").items()
                      if s.get(".type") == "wifi-device" and "usb" not in s.get("path", ""))

    def radio_band(self, r):
        """2 or 5 (GHz) for a built-in radio: its uci band, else hwmode, else the last radio is 5 GHz."""
        sec = self.s.uci_show("wireless").get(f"wireless.{r}", {})
        band, hw = sec.get("band") or "", sec.get("hwmode") or ""
        if band:
            return 2 if band == "2g" else 5
        if hw:
            return 5 if hw == "11a" else 2
        radios = self.radios()
        return 5 if len(radios) > 1 and r == radios[-1] else 2

    def sta_radio(self):
        """The radio the Wi-Fi uplink is joined on, or None."""
        sec = self.s.uci_show("wireless").get("wireless.satmux_sta", {})
        return sec.get("device") if sec.get("ssid") and sec.get("disabled", "0") != "1" else None

    def place_aps(self, sta):
        """Our networks go on the radio the uplink doesn't use: 5 GHz while the uplink is on 2.4 GHz (or
        not joined), 2.4 GHz when it is on 5 GHz. Low power there; full power for the uplink."""
        radios, w = self.radios(), self.s.uci_show("wireless")
        if not radios:
            return
        if sta in radios and len(radios) > 1:
            ap = next(r for r in radios if r != sta)
        else:
            ap = next((r for r in radios if self.radio_band(r) == 5), radios[0])
        # Airplane Mode (the side switch) turns them off too; the uplink and Ethernet stay up
        on = self.flag("satmux.main.wifi") and not self.flag("satmux.main.airplane", False)
        shared =self.flag("satmux.main.shared_wifi", self.ssids()["shared_enabled"]) and self.has_home()
        for r in radios:
            for net, want in (("home", on), ("shared", on and shared)):
                if f"wireless.satmux_{net}_{r}" in w:
                    self.s.uci("set", f"wireless.satmux_{net}_{r}.disabled={'0' if want and r == ap else '1'}")
            if r == ap and r != sta:
                self.s.uci("set", f"wireless.{r}.txpower={AP_TXPOWER}")
            elif "txpower" in w.get(f"wireless.{r}", {}):
                self.s.uci("delete", f"wireless.{r}.txpower")

    def usb_radio(self):
        """A USB Wi-Fi adapter's radio (the second Wi-Fi uplink), or None."""
        found = sorted(n.split(".")[1] for n, s in self.s.uci_show("wireless").items()
                       if s.get(".type") == "wifi-device" and "usb" in s.get("path", ""))
        return found[0] if found else None

    # ---- uplinks: what each one is doing, checked like an iPhone does, cached for 15 s
    def iface_device(self, iface):
        rc, out = self.s.run(["ubus", "call", f"network.interface.{iface}", "status"])
        if rc != 0:
            return None, False
        try:
            st = json.loads(out)
        except ValueError:
            return None, False
        return st.get("l3_device") or st.get("device"), bool(st.get("up"))

    def captive(self, dev):
        url = "http://captive.apple.com/hotspot-detect.html"
        # decided by the answer, not its body: many login pages send a bare redirect
        rc, out = self.s.run(["curl", "-s", "--interface", dev, "--max-time", "6", "-w", "\n%{http_code}", url], timeout=8)
        body, _, code = out.rpartition("\n")
        if code.strip() == "200" and "Success" in body:
            return "online"
        return "portal" if code.strip() not in ("", "000") else "down"

    def uplinks(self, fresh=False):
        cache = jload(self.s, UPLINK_CACHE, {})
        if not fresh and cache.get("t", 0) > self.s.now() - 15:
            return cache["uplinks"]
        login = self.login_status()
        ssids = self.ssids()
        usb = self.usb_radio()
        status = jload(self.s, STATUS, {})
        out = []
        for uid, kind, iface in UPLINKS:
            if uid == "wifi2" and not usb:
                continue
            dev, up = self.iface_device(iface)
            u = {"id": uid, "kind": kind, "state": "down"}
            if kind == "wifi":
                sta = ssids["sta2" if uid == "wifi2" else "sta"] or {}
                u.update(ssid=sta.get("ssid", ""), secure=sta.get("encryption", "none") != "none", connections=0)
            if kind == "phone":
                u.update(name=self.opt("satmux.main.phone_name", "Phone"), plugged=bool(dev), today=self.daily().get("phone_bytes", 0))
            if dev and up:
                u["state"] = self.captive(dev)
                u["connections"] = (status.get("uplinks", {}).get(dev) or {}).get("carriers", 0)
                if u["state"] == "online" and status.get("rtt_ms"):
                    u["latency_ms"] = status["rtt_ms"]
            if login and login.get("dev") == dev:
                u["state"] = "login"
            out.append(u)
        # the phone waits while Wi-Fi or Ethernet is online
        if any(x["state"] == "online" for x in out if x["kind"] != "phone"):
            for x in out:
                if x["kind"] == "phone" and x["state"] == "online":
                    x["state"] = "standby"
        self.s.write(UPLINK_CACHE, json.dumps({"t": self.s.now(), "uplinks": out}))
        return out

    def login_status(self):
        rc, out = self.s.run(["/usr/libexec/satmux/login.sh", "--status"])
        parts = out.split()
        if rc == 0 and len(parts) == 2:
            return {"dev": parts[0], "seconds": int(parts[1])}
        return None

    # ---- Satmux Can't Connect: the uplink reaches the internet, no relay does
    def reach(self):
        return jload(self.s, REACH, {})

    def blocked(self):
        return self.reach().get("state") == "blocked"

    def router_vpns(self):
        """VPNs on this router, for Can't Connect: satmux sections of type vpn naming an OpenWrt interface
        that carries everything (option network, e.g. proto wireguard; option label). None by default."""
        out = []
        for name, sec in self.s.uci_show("satmux").items():
            sid = name.split(".")[1]
            if sec.get(".type") == "vpn" and sec.get("network") and re.fullmatch(r"[A-Za-z0-9_]{1,32}", sid):
                out.append({"id": sid, "name": " ".join(str(sec.get("label", "")).split()) or sid})
        return out

    def active_uplink(self):
        """(id, uci interface, device, key) of the uplink carrying traffic, or None. The key changes
        when the uplink network does (another uplink, or Wi-Fi joined to another network)."""
        for uid, iface in BY_METRIC:
            dev, up = self.iface_device(iface)
            if dev and up:
                key = uid
                if uid in STA:
                    key += ":" + (self.s.uci("get", f"wireless.{STA[uid][0]}.ssid") or "")
                return uid, iface, dev, key
        return None

    def relay_reachable(self, dev):
        """Any of the relay's ports answers a TCP connection over this device."""
        relay = profile_relay(self.s.read(PROFILE))
        if not relay:
            return True
        host, port = relay
        ports = [port]
        for k, v in query_pairs(self.s.read(PROFILE)):
            if k == "alt":
                ports += [p for p in map(port_num, v.split(",")) if p]
        ports += RELAY_PORTS
        for p in dict.fromkeys(ports):
            rc, out = self.s.run(["curl", "-s", "-k", "-o", "/dev/null", "--interface", dev, "--connect-timeout", "4",
                                  "-m", "6", "-w", "%{time_connect}", f"https://{host}:{p}/"], timeout=8)
            try:
                if float(out.strip() or 0) > 0:
                    return True
            except ValueError:
                pass
        return False

    def set_reach(self, doc):
        self.s.write(REACH, json.dumps(doc))

    def watch(self):
        """Every minute (cron). No carrier for a minute while the uplink reaches the internet (not a
        login page) and no relay port answers: Can't Connect. Web pages go to the router page and
        nothing else leaves, until Try Again, carriers come back, or Use Without Satmux (which lasts
        until the uplink network changes)."""
        now = self.s.now()
        reach = self.reach()
        state = reach.get("state", "ok")
        if state == "direct":
            up = self.active_uplink()
            if up and up[3] == reach.get("uplink"):
                return state
            self.s.spawn([GUARD, "off"])
            self.set_reach({"state": "ok", "zero_since": now})
            return "ok"
        status = jload(self.s, STATUS, {})
        fresh = status.get("time", 0) > now - 10
        working = self.opt("satmux.main.mode", "satmux") == "satmux" and bool(self.s.read(PROFILE)) and self.setup_step() >= 4
        if not working or (fresh and status.get("carriers", 0)):
            if state == "blocked":
                self.s.spawn([GUARD, "off"])
            if state != "ok" or "zero_since" in reach:
                self.set_reach({"state": "ok"})
            return "ok"
        if state == "blocked":
            return state
        if not fresh:
            return "ok"
        if "zero_since" not in reach:
            self.set_reach({"state": "ok", "zero_since": now})
            return "ok"
        if now - reach["zero_since"] < 50:
            return "ok"
        up = self.active_uplink()
        if not up or self.captive(up[2]) != "online" or self.relay_reachable(up[2]):
            return "ok"
        self.set_reach({"state": "blocked", "since": now, "uplink": up[3]})
        self.s.spawn([GUARD, "block"])
        return "blocked"

    # ---- devices: DHCP leases, neighbours, names, reservations, per-device counters
    def leases(self):
        out = {}
        for line in (self.s.read(LEASES) or "").splitlines():
            p = line.split()
            if len(p) >= 4 and mac_ok(p[1]):
                out[p[1].lower()] = {"ip": p[2], "hostname": "" if p[3] == "*" else p[3]}
        return out

    def neighbours(self):
        rc, out = self.s.run(["ip", "-j", "neigh", "show"])
        try:
            rows = json.loads(out) if rc == 0 else []
        except ValueError:
            rows = []
        return {r["lladdr"].lower(): r["dst"] for r in rows
                if r.get("lladdr") and ":" not in r.get("dst", ":") and set(r.get("state", [])) & {"REACHABLE", "DELAY", "PROBE", "STALE"}}

    def reservations(self):
        out = {}
        for name, sec in self.s.uci_show("dhcp").items():
            if sec.get(".type") == "host" and sec.get("mac") and sec.get("ip"):
                macs = sec["mac"] if isinstance(sec["mac"], list) else sec["mac"].split()
                for m in macs:
                    out[m.lower()] = {"section": name.split(".")[1], "ip": sec["ip"], "name": sec.get("name", "")}
        return out

    def known_devices(self):
        out = {}
        for name, sec in self.s.uci_show("satmux").items():
            if sec.get(".type") == "device" and mac_ok(sec.get("mac", "")):
                out[sec["mac"].lower()] = {"section": name.split(".")[1], "name": sec.get("name", ""), "kind": sec.get("kind", ""),
                                           "last_seen": int(sec.get("last_seen", "0") or 0)}
        return out

    def paused(self):
        rc, out = self.s.run(["nft", "-j", "list", "set", "inet", NFT_ACCT, "paused"])
        return {str(e).lower() for e in nft_elements(out)} if rc == 0 else set()

    def counters(self):
        """Per-IP bytes from the accounting sets, as {ip: [up, down]}."""
        res = {}
        for i, name in enumerate(("up", "down")):
            rc, out = self.s.run(["nft", "-j", "list", "set", "inet", NFT_ACCT, name])
            if rc != 0:
                continue
            for ip, b in nft_counters(out).items():
                res.setdefault(ip, [0, 0])[i] = b
        return res

    def sample_traffic(self, by_ip, ip_mac):
        """Rates since the last sample and today's totals per MAC (kept in /tmp)."""
        now = self.s.now()
        today = time.strftime("%Y-%m-%d", time.localtime(now))
        st = jload(self.s, ACCT, {})
        prev, dt = st.get("bytes", {}), now - st.get("t", 0)
        totals = st.get("today", {}) if st.get("date") == today else {}
        rates = st.get("rates", {}) if dt < 1 else {}
        for ip, (up, down) in by_ip.items():
            mac = ip_mac.get(ip)
            if not mac:
                continue
            p_up, p_down = prev.get(ip, [0, 0])   # counters start at zero when the table is created
            d_up, d_down = (up - p_up, down - p_down) if up >= p_up and down >= p_down else (up, down)  # counters reset
            t = totals.setdefault(mac, [0, 0])
            t[0] += d_up
            t[1] += d_down
            if 1 <= dt <= 60:
                rates[mac] = [int(d_up * 8 / dt), int(d_down * 8 / dt)]
        if dt >= 1:
            self.s.write(ACCT, json.dumps({"t": now, "date": today, "bytes": by_ip, "today": totals, "rates": rates}))
        return rates, totals

    def devices(self):
        lan, leases, neigh = self.lan_info(), self.leases(), self.neighbours()
        known, res, paused = self.known_devices(), self.reservations(), self.paused()
        ip_mac = {v["ip"]: m for m, v in leases.items()}
        ip_mac.update({ip: m for m, ip in neigh.items()})
        rates, totals = self.sample_traffic(self.counters(), ip_mac)
        home, shared = net24(lan["router_ip"]), net24(SHARED_NET)
        now = int(self.s.now())
        out = []
        for mac in sorted(set(leases) | set(known) | set(res)):
            ip = neigh.get(mac) or leases.get(mac, {}).get("ip", "")
            try:
                addr = ipaddress.IPv4Address(ip) if ip else None
            except ValueError:
                addr = None
            network = "shared" if addr and addr in shared else "home"
            online = mac in neigh
            k = known.get(mac, {})
            name = k.get("name") or res.get(mac, {}).get("name") or leases.get(mac, {}).get("hostname") or mac.upper()
            up, down = totals.get(mac, [0, 0])
            r_up, r_down = rates.get(mac, [0, 0])
            d = {"mac": mac, "name": name, "kind": k.get("kind") or guess_kind(name), "network": network,
                 "ip": ip if online else "", "online": online, "rx_rate": r_down, "tx_rate": r_up,
                 "today_rx": down, "today_tx": up, "reserved": mac in res, "paused": mac in paused,
                 "last_seen": now if online else k.get("last_seen") or 0, "since": k.get("since") or now}
            if mac in res:
                d["reserved_ip"] = res[mac]["ip"]
            if addr and addr not in home and addr not in shared:
                continue
            out.append(d)
        return out

    # ---- latency, carriers and today's saved round trips
    def daily(self):
        return jload(self.s, DAILY, {})

    def sample(self):
        """Every minute (cron) and on each state read: latency history and today's saved round trips."""
        now = self.s.now()
        status = jload(self.s, STATUS, {})
        fresh = status.get("time", 0) > now - 10
        lat = jload(self.s, LATENCY, {"series": []})
        minute = int(now // 60)
        if fresh and status.get("rtt_ms") and lat.get("minute") != minute:
            lat["series"] = (lat.get("series", []) + [round(status["rtt_ms"])])[-60:]
            lat["minute"] = minute
            self.s.write(LATENCY, json.dumps(lat))
        d = self.daily()
        today = time.strftime("%Y-%m-%d", time.localtime(now))
        if d.get("date") != today:
            d = {"date": today, "rtt_saved": 0, "opens": 0,
                 "last_rtt_saved": d.get("last_rtt_saved", 0), "last_opens": d.get("last_opens", 0)}
        if fresh:
            for key in ("rtt_saved", "opens"):
                cur, last = int(status.get(key, 0)), int(d.get("last_" + key, 0))
                d[key] = d.get(key, 0) + (cur - last if cur >= last else cur)   # the client restarted
                d["last_" + key] = cur
        self.s.write(DAILY, json.dumps(d))
        return lat, d

    def latency(self):
        lat, _ = self.sample()
        series = lat.get("series", [])
        status = jload(self.s, STATUS, {})
        now_ms = status.get("rtt_ms") if status.get("time", 0) > self.s.now() - 10 else None
        if not series:
            return {"now_ms": now_ms, "typical_ms": None, "series": []}
        q = sorted(series)
        typical = [round(q[int(len(q) * 0.25)]), round(q[min(len(q) - 1, int(len(q) * 0.75))])]
        return {"now_ms": now_ms, "typical_ms": typical, "series": series}

    # ---- state
    def state(self):
        step = self.setup_step()
        w = self.ssids()
        suf = self.suffix()
        status = jload(self.s, STATUS, {})
        fresh = status.get("time", 0) > self.s.now() - 10
        login = self.login_status()
        uplinks = self.uplinks()
        _, daily = self.sample()
        speed = jload(self.s, SPEED_RUN, {})
        running = bool(speed.get("running")) and speed.get("t", 0) > self.s.now() - 120
        doc = {
            "setup": {"step": step, "default_home": f"satmux-{suf}",
                      "default_home_pass": self.label_password() if step == 1 else ""},
            "mode": self.opt("satmux.main.mode", "satmux"),
            "exit": self.opt("satmux.main.exit_name", "Home") if self.s.read(PROFILE) else None,
            "has_profile": bool(self.s.read(PROFILE)),
            "wifi": self.flag("satmux.main.wifi"),
            "airplane": self.flag("satmux.main.airplane", False),
            "reach": self.reach().get("state", "ok"),
            "reach_vpn": next((v["name"] for v in self.router_vpns() if v["id"] == self.reach().get("vpn")), None),
            "vpns": self.router_vpns(),
            "login": {"uplink": "wifi", "seconds": login["seconds"]} if login else None,
            "uplinks": uplinks,
            "networks": {"home": {"ssid": w["home"] or f"satmux-{suf}", "enabled": True},
                         # the second network: only with a home connection; named after the main one and
                         # its exit until given a name of its own
                         "shared": {"ssid": self.shared_ssid(), "available": self.has_home(),
                                    "enabled": w["shared_enabled"] and self.has_home(), "exit": self.shared_exit(),
                                    "custom_name": self.opt("satmux.shared.custom_name") == "1"}},
            "exits": self.exits(),
            "devices": self.devices(),
            "lan": self.lan_info(),
            "settings": {"use_phone": self.flag("satmux.main.use_phone"), "join_known": self.flag("satmux.main.join_known"),
                         "auto_update": self.flag("satmux.main.auto_update"), "vpn": self.flag("satmux.main.vpn"),
                         "version": (self.s.read("/usr/share/satmux/VERSION") or "").strip() or "0.0.0",
                         "update_checked": None, "update_available": None},
            "known_networks": self.known_networks(),
            "latency": self.latency(),
            "stats": self.stats(daily),
            "speedtest": {"running": running, "phase": speed.get("phase", ""), "progress": speed.get("progress", 0),
                          "results": jload(self.s, SPEEDTESTS, [])},
            "diag": {"relay": status.get("relay") if fresh else None, "carriers": status.get("carriers", 0) if fresh else 0,
                     "wanted": status.get("wanted", 12), "streams": status.get("streams", 0) if fresh else 0,
                     "rtt_ms": None, "model": (self.s.read("/tmp/sysinfo/model") or "").strip() or "Router",
                     "serial": self.serial(), "firmware": self.firmware(), "uptime": self.uptime(), "mem_free": self.mem_free()},
        }
        return doc

    def stats(self, daily):
        return {"rtt_saved": daily.get("rtt_saved", 0), "opens": daily.get("opens", 0), **self.traffic_today()}

    def traffic_today(self):
        st = jload(self.s, ACCT, {})
        tot = st.get("today", {}) if st.get("date") == time.strftime("%Y-%m-%d", time.localtime(self.s.now())) else {}
        up = sum(v[0] for v in tot.values())
        down = sum(v[1] for v in tot.values())
        return {"today_rx": down, "today_tx": up, "by_uplink": []}

    def known_networks(self):
        return [sec.get("ssid") for sec in self.s.uci_show("satmux").values() if sec.get(".type") == "network" and sec.get("ssid")]

    def firmware(self):
        rel = self.s.read("/etc/openwrt_release") or ""
        m = re.search(r"DISTRIB_RELEASE='([^']+)'", rel)
        gl = (self.s.read("/etc/glversion") or "").strip()
        return " ".join(x for x in (gl, f"(OpenWrt {m.group(1)})" if m else "") if x) or "OpenWrt"

    def uptime(self):
        try:
            secs = int(float((self.s.read("/proc/uptime") or "0").split()[0]))
        except ValueError:
            return ""
        d, h, m = secs // 86400, secs % 86400 // 3600, secs % 3600 // 60
        unit = lambda n, w: f"{n} {w}{'s' * (n != 1)}"
        parts = ([unit(d, "day")] if d else []) + ([unit(h, "hour")] if h else []) + [unit(m, "minute")]
        return ", ".join(parts[:2])

    def mem_free(self):
        m = re.search(r"MemAvailable:\s+(\d+)", self.s.read("/proc/meminfo") or "")
        return f"{int(m.group(1)) // 1024} MB" if m else ""

    # ---- Wi-Fi scan
    def scan_device(self, name, radio):
        """What to scan a radio through, and the temporary interface to remove afterwards.
        A station scans every channel; an access point only its own channel list (the 5 GHz radio
        would miss a plane on 149), so a radio without a station gets a temporary one. A radio with
        no interface at all scans by its own name (iwinfo adds a station for it)."""
        ifaces = [i for i in radio.get("interfaces", []) if i.get("ifname")]
        for i in ifaces:
            if (i.get("config") or {}).get("mode") == "sta":
                return i["ifname"], None
        if not ifaces:
            return name, None
        phy = (self.s.read(f"/sys/class/net/{ifaces[0]['ifname']}/phy80211/name") or "").strip()
        tmp = f"scan-{name}"[:15]
        self.s.run(["iw", "dev", tmp, "del"])   # left over from a scan that was cut short
        if phy and self.s.run(["iw", "phy", phy, "interface", "add", tmp, "type", "managed"])[0] == 0:
            if self.s.run(["ip", "link", "set", tmp, "up"])[0] == 0:
                return tmp, tmp
            self.s.run(["iw", "dev", tmp, "del"])
        return ifaces[0]["ifname"], None

    def iw_scan(self, dev):
        """Scan the radio's channels a few at a time: with an access point on the same radio
        (MT7615), one long scan returns only cached results or hangs, while 4 channels answer in
        under a second. Radar (DFS) channels are skipped: they need passive scanning and planes don't
        use them. Only networks seen in this scan count (iw also prints its cache). Rows in iwinfo's
        format."""
        rc, out = self.s.run(["iw", "dev", dev, "info"])
        m = re.search(r"wiphy (\d+)", out or "")
        freqs = []
        if m:
            rc, ch = self.s.run(["iw", "phy", f"phy{m.group(1)}", "channels"])
            for block in re.split(r"\n(?=\s*\*\s+\d)", ch or ""):
                f = re.search(r"\*\s+(\d+)(?:\.\d+)? MHz \[\d+\]", block)
                if f and not re.search(r"disabled|Radar detection|No IR", block):
                    freqs.append(f.group(1))
        chunks = [freqs[k:k + 4] for k in range(0, len(freqs), 4)] or [[]]
        found = {}
        for chunk in chunks:
            cmd = ["timeout", "8", "iw", "dev", dev, "scan"] + (["freq"] + chunk if chunk else [])
            for _ in range(3):
                rc, out = self.s.run(cmd, timeout=10)
                if rc != 240:   # -16: busy with another scan
                    break
                time.sleep(1)
            if rc != 0:
                continue
            cur, rows = None, []
            for line in (out or "").splitlines():
                t = line.strip()
                if line.startswith("BSS "):
                    cur = {"bss": line.split("(")[0][4:].strip(), "ssid": "", "quality": 0, "quality_max": 70,
                           "channel": 0, "encryption": {"enabled": False}, "fresh": True}
                    rows.append(cur)
                elif cur is None:
                    continue
                elif t.startswith("freq:"):
                    f = float(t.split()[1])
                    cur["channel"] = int((f - 2407) / 5) if f < 3000 else int((f - 5000) / 5)
                elif t.startswith("signal:"):
                    cur["quality"] = max(0, min(70, int(float(t.split()[1]) + 110)))
                elif re.match(r"last seen: \d+ ms ago", t):   # not the "[boottime]" line
                    cur["fresh"] = int(t.split()[2]) <= 1500
                elif t.startswith("SSID:"):
                    cur["ssid"] = t[5:].strip()
                elif t.startswith(("RSN:", "WPA:")) or (t.startswith("capability:") and "Privacy" in t):
                    cur["encryption"] = {"enabled": True}
            for r in rows:   # a later chunk prints earlier finds again from the cache: keep the fresh one
                if r["fresh"] or r["bss"] not in found:
                    found[r["bss"]] = r
        return [{k: v for k, v in r.items() if k not in ("fresh", "bss")} for r in found.values() if r["fresh"]]

    def scan(self, uplink="wifi"):
        """Networks seen by the radios of one Wi-Fi uplink (built-in, or the USB adapter for wifi2)."""
        mine = ([self.usb_radio()] if self.usb_radio() else []) if uplink == "wifi2" else self.radios()
        rc, out = self.s.run(["ubus", "call", "network.wireless", "status"])
        try:
            radios = json.loads(out) if rc == 0 else {}
        except ValueError:
            radios = {}
        seen, bands = {}, {}
        for name, radio in radios.items():
            if name not in mine:
                continue
            dev, tmp = self.scan_device(name, radio)
            for _ in (0,):   # one pass; "break" ends it
                if tmp:
                    try:
                        rows = self.iw_scan(tmp)
                    finally:
                        self.s.run(["iw", "dev", tmp, "del"])
                else:
                    rc, res = self.s.run(["ubus", "call", "iwinfo", "scan", json.dumps({"device": dev})], timeout=30)
                    if rc != 0 and dev != name:   # a listed interface that never started: scan by the radio's name
                        rc, res = self.s.run(["ubus", "call", "iwinfo", "scan", json.dumps({"device": name})], timeout=30)
                    try:
                        rows = json.loads(res).get("results", []) if rc == 0 else []
                    except ValueError:
                        rows = []
                for r in rows:
                    ssid = r.get("ssid")
                    if not ssid:
                        continue
                    q = (r.get("quality") or 0) / max(1, r.get("quality_max") or 70)
                    enc = r.get("encryption") or {}
                    bands.setdefault(ssid, set()).add(5 if (r.get("band") == 5 or (r.get("channel") or 0) > 14) else 2)
                    cur = seen.get(ssid)
                    if not cur or q > cur["signal"]:
                        seen[ssid] = {"ssid": ssid, "secure": bool(enc.get("enabled")), "signal": round(min(1, q), 2),
                                      "band": 5 if (r.get("band") == 5 or (r.get("channel") or 0) > 14) else 2}
                break
        for ssid, n in seen.items():
            n["band"] = 2 if 2 in bands[ssid] else 5
        return {"networks": sorted(seen.values(), key=lambda n: -n["signal"])}

    # ---- actions
    def act(self, action, b, remote="", session=None):
        fn = getattr(self, "a_" + action, None)
        if not fn:
            raise ApiError("Unknown action.", 404)
        return fn(b if isinstance(b, dict) else {}) or {"ok": True}

    def commit(self, *configs):
        for c in configs:
            self.s.uci("commit", c)

    def a_mode(self, b):
        if b.get("mode") not in ("satmux", "off"):
            raise ApiError("Unknown mode.")
        self.s.uci("set", f"satmux.main.mode={b['mode']}")
        self.commit("satmux")
        self.s.spawn(["/etc/init.d/satmux", "restart"])

    def a_login(self, b):
        iface = dict((u, i) for u, _, i in UPLINKS).get(b.get("uplink"))
        if not iface:
            raise ApiError("Unknown connection.")
        rc, out = self.s.run(["/usr/libexec/satmux/login.sh", iface, "5"])
        if rc != 0:
            raise ApiError(out.strip() or "Can't start login.")
        self.s.write(UPLINK_CACHE, "{}")

    def a_login_stop(self, b):
        self.s.run(["/usr/libexec/satmux/login.sh", "--stop"])
        self.s.write(UPLINK_CACHE, "{}")

    def a_settings(self, b):
        for k in ("use_phone", "join_known", "auto_update", "vpn"):
            if k in b:
                self.s.uci("set", f"satmux.main.{k}={'1' if b[k] else '0'}")
        self.commit("satmux")
        if "vpn" in b:   # the router's UDP and VPN rules (uci only now)
            self.s.spawn(["/etc/init.d/satmux", "restart"])
        if "use_phone" in b:
            self.s.uci("set", f"network.tethering.auto={'1' if b['use_phone'] else '0'}")
            self.commit("network")
            self.s.spawn(["ifup" if b["use_phone"] else "ifdown", "tethering"])

    def a_shared(self, b):
        """The -home network on or off. The first time it comes on it gets a new password, shown once."""
        on = bool(b.get("enabled"))
        if on and not self.has_home():
            raise ApiError("No home connection.")
        out = None
        if on and self.opt("satmux.shared.keyed") != "1":
            pw = self.home_password()
            for r in self.radios():
                if f"wireless.satmux_shared_{r}" in self.s.uci_show("wireless"):
                    self.s.uci("set", f"wireless.satmux_shared_{r}.key={pw}")
            self.s.uci("set", "satmux.shared.keyed=1")
            out = {"ok": True, "password": pw}
        if self.opt("satmux.shared.exit") is None:
            self.s.uci("set", "satmux.shared.exit=home")
        self.s.uci("set", f"satmux.main.shared_wifi={'1' if on else '0'}")
        self.place_aps(self.sta_radio())
        self.commit("satmux", "wireless")
        self.s.spawn(["sh", "-c", "wifi reload; /etc/init.d/satmux restart"])
        return out

    def a_wifi(self, b):
        """The router's own Wi-Fi networks; off = Ethernet only. The -home network comes back as it was."""
        on = bool(b.get("enabled"))
        if self.opt("satmux.main.shared_wifi") is None:   # routers set up before this kept it in wireless only
            self.s.uci("set", f"satmux.main.shared_wifi={'1' if self.ssids()['shared_enabled'] else '0'}")
        self.s.uci("set", f"satmux.main.wifi={'1' if on else '0'}")
        self.place_aps(self.sta_radio())
        self.commit("satmux", "wireless")
        self.s.spawn([WIFI_RELOAD])

    def a_network(self, b):
        """The main network's name and password, or the second network's name and password. The second
        network's name follows the main one and its exit until it is given a name of its own; typing
        the followed name again makes it follow."""
        net = b.get("net")
        if net not in ("home", "shared"):
            raise ApiError("Unknown network.")
        named = net == "home" or b.get("ssid") is not None
        if named:
            check_ssid(b.get("ssid"))
        if net == "home" and len(b["ssid"].strip().encode()) > 27:   # room for "-home"
            raise ApiError("Name too long.")
        check_pass(b.get("pass"), required=not named)
        w = self.s.uci_show("wireless")
        ssid = b["ssid"].strip() if named else None
        follow = net == "home" and self.opt("satmux.shared.custom_name") != "1"
        shared_ssid = self.follow_ssid(base=ssid) if follow else ssid if net == "shared" else None
        for r in self.radios():
            if net == "home":
                self.s.uci("set", f"wireless.satmux_home_{r}.ssid={ssid}")
            if shared_ssid and f"wireless.satmux_shared_{r}" in w:
                self.s.uci("set", f"wireless.satmux_shared_{r}.ssid={shared_ssid}")
            if b.get("pass"):
                self.s.uci("set", f"wireless.satmux_{net}_{r}.key={b['pass']}")
        if net == "shared":
            if named:
                self.s.uci("set", f"satmux.shared.custom_name={'0' if ssid == self.follow_ssid() else '1'}")
            if b.get("pass"):
                self.s.uci("set", "satmux.shared.keyed=1")
            self.commit("satmux")
        self.commit("wireless")
        self.s.spawn([WIFI_RELOAD])

    def a_shared_exit(self, b):
        """Where the second network exits. Its name follows unless it has one of its own; the password
        stays. Its client restarts on the new exit."""
        ex = b.get("exit")
        if not isinstance(ex, str) or not any(e["id"] == ex for e in self.exits()):
            raise ApiError("Unknown exit.")
        renamed = self.opt("satmux.shared.custom_name") != "1" and self.follow_ssid(exit_id=ex) != self.follow_ssid()
        self.s.uci("set", f"satmux.shared.exit={ex}")
        if renamed:
            self.set_shared_ssid(self.follow_ssid(exit_id=ex))
        self.commit("satmux", "wireless")
        if renamed:
            self.s.spawn([WIFI_RELOAD])
        self.s.spawn(["/etc/init.d/satmux", "restart"])

    def a_try_again(self, b):
        """Can't Connect: try the relay again (Use Without Satmux ends too)."""
        if self.reach().get("state", "ok") != "ok":
            self.s.spawn([GUARD, "off"])
        self.set_reach({"state": "ok", "zero_since": self.s.now()})
        self.s.spawn(["/etc/init.d/satmux", "restart"])

    def a_use_direct(self, b):
        """Can't Connect: Use Without Satmux, until the uplink network changes."""
        if not self.blocked():
            raise ApiError("Satmux is connected.")
        up = self.active_uplink()
        if not up:
            raise ApiError("No internet connection.")
        self.s.spawn([GUARD, "direct", up[1]])
        self.set_reach({"state": "direct", "since": self.s.now(), "uplink": up[3]})

    def a_use_vpn(self, b):
        """Can't Connect: Use <VPN>, a VPN on this router: everything leaves through its interface, until
        the uplink network changes."""
        if not self.blocked():
            raise ApiError("Satmux is connected.")
        vid = b.get("id")
        if not any(v["id"] == vid for v in self.router_vpns()):
            raise ApiError("Unknown VPN.")
        up = self.active_uplink()
        if not up:
            raise ApiError("No internet connection.")
        self.s.spawn([GUARD, "direct", self.opt(f"satmux.{vid}.network")])
        self.set_reach({"state": "direct", "since": self.s.now(), "uplink": up[3], "vpn": vid})

    def airplane(self, on):
        """The side switch (airplane.sh): Airplane Mode turns our networks off; the Wi-Fi uplink and
        Ethernet stay up."""
        self.s.uci("set", f"satmux.main.airplane={'1' if on else '0'}")
        self.place_aps(self.sta_radio())
        self.commit("satmux", "wireless")
        self.s.spawn([WIFI_RELOAD])

    def a_device(self, b):
        mac = str(b.get("mac", "")).lower()
        if not mac_ok(mac):
            raise ApiError("Unknown device.")
        known = self.known_devices().get(mac)
        sec = known["section"] if known else "dev_" + mac.replace(":", "")
        if not known:
            self.s.uci("set", f"satmux.{sec}=device")
            self.s.uci("set", f"satmux.{sec}.mac={mac}")
        if b.get("name"):
            name = str(b["name"]).strip()[:64]
            self.s.uci("set", f"satmux.{sec}.name={name}")
        if "paused" in b:
            self.s.uci("set", f"satmux.{sec}.paused={'1' if b['paused'] else '0'}")
            verb = "add" if b["paused"] else "delete"
            self.s.run(["nft", verb, "element", "inet", NFT_ACCT, "paused", "{ " + mac + " }"])
        self.commit("satmux")
        res = self.reservations()
        if "reserved" in b or "reserved_ip" in b:
            want = b.get("reserved", mac in res)
            if not want:
                if mac in res:
                    self.s.uci("delete", f"dhcp.{res[mac]['section']}")
            else:
                ip = valid_ip(b.get("reserved_ip") or "")
                lan = self.lan_info()
                if not ip:
                    raise ApiError("Invalid IP address.")
                net = net24(lan["router_ip"])
                addr = ipaddress.IPv4Address(ip)
                if addr not in net or addr in (net.network_address, net.broadcast_address):
                    raise ApiError(f"Must be between {net.network_address + 1} and {net.broadcast_address - 1}.")
                if ip == lan["router_ip"]:
                    raise ApiError("Address used by the router.")
                if any(v["ip"] == ip and m != mac for m, v in res.items()):
                    raise ApiError("Address already reserved.")
                hsec = res[mac]["section"] if mac in res else "satmux_" + mac.replace(":", "")
                if mac not in res:
                    self.s.uci("set", f"dhcp.{hsec}=host")
                    self.s.uci("set", f"dhcp.{hsec}.mac={mac}")
                self.s.uci("set", f"dhcp.{hsec}.ip={ip}")
                nm = re.sub(r"[^A-Za-z0-9-]", "-", str(b.get("name") or (known or {}).get("name") or "device"))[:40].strip("-") or "device"
                self.s.uci("set", f"dhcp.{hsec}.name={nm}")
            self.commit("dhcp")
            self.s.spawn(["/etc/init.d/dnsmasq", "reload"])

    def a_forget(self, b):
        mac = str(b.get("mac", "")).lower()
        k = self.known_devices().get(mac)
        if k:
            self.s.uci("delete", f"satmux.{k['section']}")
            self.commit("satmux")
        r = self.reservations().get(mac)
        if r:
            self.s.uci("delete", f"dhcp.{r['section']}")
            self.commit("dhcp")
        if mac_ok(mac):   # only a MAC address goes into the nft command line
            self.s.run(["nft", "delete", "element", "inet", NFT_ACCT, "paused", "{ " + mac + " }"])

    def a_forget_network(self, b):
        """Forget a Wi-Fi network the router joined: no longer known, and left now if it's the uplink."""
        ssid = b.get("ssid")
        check_ssid(ssid)
        for name, sec in self.s.uci_show("satmux").items():
            if sec.get(".type") == "network" and sec.get("ssid") == ssid:
                self.s.uci("delete", name)
        self.commit("satmux")
        left = False
        for sta in ("satmux_sta", "satmux_sta2"):
            if self.s.uci("get", f"wireless.{sta}.ssid") == ssid:
                self.s.uci("set", f"wireless.{sta}.disabled=1")
                self.s.uci("delete", f"wireless.{sta}.ssid")
                self.s.uci("delete", f"wireless.{sta}.key")
                left = True
        if left:
            self.place_aps(self.sta_radio())
            self.commit("wireless")
            self.s.spawn([WIFI_RELOAD])
            self.s.write(UPLINK_CACHE, "{}")

    def a_lan(self, b):
        rip, s, e = (valid_ip(b.get(k) or "") for k in ("router_ip", "dhcp_start", "dhcp_end"))
        if not rip or not ipaddress.IPv4Address(rip).is_private or rip.endswith((".0", ".255")):
            raise ApiError("Use a private address.")
        net = net24(rip)
        if net.overlaps(net24(SHARED_NET)):
            raise ApiError("Address in use.")
        for v in (s, e):
            if not v or ipaddress.IPv4Address(v) not in net:
                raise ApiError(f"Must be in {str(net.network_address).rsplit('.', 1)[0]}.x.")
        si, ei = int(s.rsplit(".", 1)[1]), int(e.rsplit(".", 1)[1])
        if si > ei:
            raise ApiError("End must be after start.")
        if si <= int(rip.rsplit(".", 1)[1]) <= ei:
            raise ApiError("Must be outside the DHCP range.")
        old_ip = self.lan_info()["router_ip"]
        old = net24(old_ip)
        self.s.uci("set", f"{LAN_IP}={rip}")
        self.s.uci("set", f"{LAN_MASK}=255.255.255.0")
        self.s.uci("set", f"{DHCP_START}={si}")
        self.s.uci("set", f"{DHCP_LIMIT}={ei - si + 1}")
        if old != net:   # reservations move with the router
            prefix = str(net.network_address).rsplit(".", 1)[0]
            for r in self.reservations().values():
                host = r["ip"].rsplit(".", 1)[1]
                if ipaddress.IPv4Address(r["ip"]) in old:
                    self.s.uci("set", f"dhcp.{r['section']}.ip={prefix}.{host}")
        self.s.uci("del_list", f"dhcp.@dnsmasq[0].address=/satmux.router/{old_ip}")
        self.s.uci("add_list", f"dhcp.@dnsmasq[0].address=/satmux.router/{rip}")
        self.commit("network", "dhcp")
        self.s.spawn(["sh", "-c", "sleep 2; /etc/init.d/network reload; /etc/init.d/dnsmasq restart"])

    def a_password(self, b):
        self.set_password(b.get("password"))

    def a_restart(self, b):
        self.s.spawn(["sh", "-c", "sleep 2; reboot"])

    def a_erase(self, b):
        self.s.spawn(["sh", "-c", "sleep 2; firstboot -y && reboot"])

    def a_update(self, b):
        raise ApiError("No update available.")

    def a_join(self, b):
        ssid = b.get("ssid")
        check_ssid(ssid)
        pw = b.get("pass") or ""
        if pw:
            check_pass(pw)
        uplink = b.get("uplink") or "wifi"
        if uplink not in STA:
            raise ApiError("Unknown connection.")
        sec, network = STA[uplink]
        if uplink == "wifi2":
            radio = self.usb_radio()
            if not radio:
                raise ApiError("Connect a USB Wi-Fi adapter.")
        else:
            # 2.4 GHz when the network offers it (planes do): it reaches further, and 5 GHz stays ours
            band = None
            for _ in range(2):   # a busy radio can miss it once
                band = next((n["band"] for n in self.scan()["networks"] if n["ssid"] == ssid), None)
                if band:
                    break
            if band is None:
                raise ApiError(f"Can't find {ssid}.")
            radios = self.radios()
            radio = next((r for r in radios if self.radio_band(r) == band), radios[0] if radios else "radio0")
        for k, v in (("", "wifi-iface"), ("device", radio), ("mode", "sta"), ("network", network), ("ssid", ssid),
                     ("encryption", "psk2" if pw else "none"), ("disabled", "0")):
            self.s.uci("set", f"wireless.{sec}{'.' + k if k else ''}={v}")
        if pw:
            self.s.uci("set", f"wireless.{sec}.key={pw}")
        else:
            self.s.uci("delete", f"wireless.{sec}.key")
        if uplink == "wifi2":   # the adapter's radio stays off until a network is joined on it
            self.s.uci("set", f"wireless.{radio}.disabled=0")
        else:
            self.place_aps(radio)
        if ssid not in self.known_networks():
            sec = "net_" + hashlib.sha1(ssid.encode()).hexdigest()[:10]
            self.s.uci("set", f"satmux.{sec}=network")
            self.s.uci("set", f"satmux.{sec}.ssid={ssid}")
            if pw:
                self.s.uci("set", f"satmux.{sec}.key={pw}")
        self.commit("wireless", "satmux")
        self.s.write(UPLINK_CACHE, "{}")
        self.s.spawn([WIFI_RELOAD])

    def a_setup_wifi(self, b):
        if self.setup_step() >= 4 and self.admin():
            raise ApiError("Already set up.", 409)
        check_ssid(b.get("home_ssid"))
        if len(b["home_ssid"].strip().encode()) > 27:   # room for "-home"
            raise ApiError("Name too long.")
        check_pass(b.get("home_pass"))
        self.s.uci("set", f"satmux.main.label_key={self.label_password()}")
        self.set_password(b.get("router_pass"))
        # turn off the stock access points; ours replace them
        for name, sec in self.s.uci_show("wireless").items():
            sname = name.split(".")[1]
            if sec.get(".type") == "wifi-iface" and sec.get("mode") == "ap" and not sname.startswith("satmux_"):
                self.s.uci("set", f"{name}.disabled=1")
        for r in self.radios():
            # the -home network starts off; it gets its own password when it is turned on
            for net, ssid, key, dis, iso in (("home", b["home_ssid"].strip(), b["home_pass"], "0", "0"),
                                             ("shared", b["home_ssid"].strip() + "-home", self.home_password(), "1", "0")):
                sec = f"wireless.satmux_{net}_{r}"
                for k, v in (("", "wifi-iface"), ("device", r), ("mode", "ap"), ("network", "lan" if net == "home" else "shared"),
                             ("ssid", ssid), ("encryption", "psk2"), ("key", key), ("disabled", dis), ("isolate", iso)):
                    self.s.uci("set", f"{sec}{'.' + k if k else ''}={v}")
            self.s.uci("set", f"wireless.{r}.disabled=0")
        self.s.uci("set", "satmux.main.shared_wifi=0")
        self.ensure_shared_network()
        self.place_aps(self.sta_radio())
        self.s.uci("set", "satmux.main.setup_step=2")
        self.commit("wireless", "network", "dhcp", "firewall", "satmux")
        self.s.spawn(["sh", "-c", "sleep 3; /etc/init.d/network reload; wifi reload; "
                                  "/etc/init.d/firewall reload; /etc/init.d/dnsmasq restart"])

    def ensure_shared_network(self):
        """The -home network: its own bridge (both radios), subnet and firewall zone, internet only."""
        for k, v in (("network.satmux_br_shared", "device"), ("network.satmux_br_shared.name", "br-shared"),
                     ("network.satmux_br_shared.type", "bridge"), ("network.shared", "interface"),
                     ("network.shared.device", "br-shared"), ("network.shared.proto", "static"), ("network.shared.ipaddr", SHARED_NET),
                     ("network.shared.netmask", "255.255.255.0"), ("dhcp.shared", "dhcp"), ("dhcp.shared.interface", "shared"),
                     ("dhcp.shared.start", "100"), ("dhcp.shared.limit", "150"), ("dhcp.shared.leasetime", "12h"),
                     ("firewall.satmux_shared", "zone"), ("firewall.satmux_shared.name", "shared"),
                     ("firewall.satmux_shared.network", "shared"),
                     ("firewall.satmux_shared.input", "REJECT"), ("firewall.satmux_shared.output", "ACCEPT"),
                     ("firewall.satmux_shared.forward", "REJECT"), ("firewall.satmux_shared_wan", "forwarding"),
                     ("firewall.satmux_shared_wan.src", "shared"), ("firewall.satmux_shared_wan.dest", "wan"),
                     ("firewall.satmux_shared_dns", "rule"), ("firewall.satmux_shared_dns.name", "satmux shared DHCP and DNS"),
                     ("firewall.satmux_shared_dns.src", "shared"), ("firewall.satmux_shared_dns.dest_port", "53 67"),
                     ("firewall.satmux_shared_dns.target", "ACCEPT"),
                     # its TCP goes to satmux on the router (an input): 18083 is its own client, 18082 the main one
                     ("firewall.satmux_shared_tcp", "rule"), ("firewall.satmux_shared_tcp.name", "satmux shared TCP"),
                     ("firewall.satmux_shared_tcp.src", "shared"), ("firewall.satmux_shared_tcp.proto", "tcp"),
                     ("firewall.satmux_shared_tcp.dest_port", "18082 18083"), ("firewall.satmux_shared_tcp.target", "ACCEPT"),
                     ("satmux.shared", "lan"), ("satmux.shared.network", "shared"),
                     ("satmux.shared.home", "0"), ("satmux.shared.exit", "home")):
            self.s.uci("set", f"{k}={v}")

    def a_profile(self, b):
        link = str(b.get("link", "")).strip()
        if not re.fullmatch(r"satmux://\S{8,8192}", link):
            raise ApiError("Not a satmux link.")
        self.s.write(PROFILE, link + "\n", 0o600)
        if self.setup_step() < 3:
            self.s.uci("set", "satmux.main.setup_step=3")
            self.commit("satmux")
        self.s.spawn(["/etc/init.d/satmux", "restart"])

    def a_setup_done(self, b):
        self.s.uci("set", "satmux.main.setup_step=4")
        self.commit("satmux")

    def a_speedtest(self, b):
        cur = jload(self.s, SPEED_RUN, {})
        if cur.get("running") and cur.get("t", 0) > self.s.now() - 120:
            return {"ok": True}
        self.s.write(SPEED_RUN, json.dumps({"running": True, "phase": "web", "progress": 0, "t": self.s.now()}))
        self.s.spawn(["python3", os.path.abspath(__file__), "speedtest"])

    def diagnostics_txt(self):
        st = self.state()
        st.pop("setup", None)
        for d in st.get("devices", []):
            d["mac"] = d["mac"][:8] + ":xx:xx:xx"
        rc, log = self.s.run(["logread", "-e", "satmux"])
        return "Satmux Router diagnostics\n\n" + json.dumps(st, indent=1) + "\n\nLog:\n" + "\n".join(log.splitlines()[-300:])


def nft_elements(out):
    try:
        doc = json.loads(out)
    except ValueError:
        return []
    for item in doc.get("nftables", []):
        if "set" in item:
            return [e if not isinstance(e, dict) else e.get("elem", {}).get("val") for e in item["set"].get("elem", [])]
    return []


def nft_counters(out):
    """`nft -j list set` with counters -> {ip: bytes}."""
    try:
        doc = json.loads(out)
    except ValueError:
        return {}
    res = {}
    for item in doc.get("nftables", []):
        for e in item.get("set", {}).get("elem", []) if "set" in item else []:
            el = e.get("elem") if isinstance(e, dict) else None
            if el and isinstance(el.get("val"), str):
                res[el["val"]] = int((el.get("counter") or {}).get("bytes", 0))
    return res


# ---------------------------------------------------------------- speed test
ASSET_RE = re.compile(r"""<(?:script[^>]+src|link[^>]+href|img[^>]+src)=["']([^"'#]+)["']""", re.I)
LINK_REL_RE = re.compile(r"""rel=["']?(?:stylesheet|preload|icon)""", re.I)


def page_assets(html, base, limit=12):
    """The first scripts, stylesheets and images a page names, as absolute https URLs, in page order:
    what a browser fetches right after the page itself."""
    out = []
    for m in ASSET_RE.finditer(html or ""):
        tag = m.group(0)
        if tag[:5].lower() == "<link" and not LINK_REL_RE.search(tag):
            continue
        u = urljoin(base, m.group(1).replace("&amp;", "&"))
        if u.startswith("https://") and u not in out:
            out.append(u)
            if len(out) >= limit:
                break
    return out


class SpeedTest:
    """Direct (the router's own connection over the active uplink) against satmux (the client's local
    SOCKS port), both to the same servers.

    Page loads: the page, then the first 12 scripts, stylesheets and images it names, 6 at a time, the
    way a browser starts a page; timed from the first request to the last byte. Each side loads its own
    copy, and which side goes first alternates from page to page, so neither always gets warm caches.
    Connect: time until a connection is ready (TLS done for HTTPS and IMAP, the server's greeting for
    SSH). Direct loss and jitter come from ICMP; through satmux, from 20 small requests (a request that
    fails counts as lost), since satmux carries TCP and apps see what those see."""
    PAGES = (("Wikipedia", "https://en.wikipedia.org/wiki/Satellite_Internet_access"),
             ("BBC News", "https://www.bbc.com/news"),
             ("GitHub", "https://github.com/"),
             ("Apple", "https://www.apple.com/"))
    WEB = ("https://www.google.com/generate_204", "https://www.cloudflare.com/cdn-cgi/trace",
           "https://www.apple.com/library/test/success.html")
    SSH = ("github.com", 22)
    MAIL = ("imap.gmail.com", 993)
    UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15"

    def __init__(self, router):
        self.r, self.s = router, router.s
        self.clock = time.monotonic

    def progress(self, phase, p):
        self.s.write(SPEED_RUN, json.dumps({"running": True, "phase": phase, "progress": round(p, 2), "t": self.s.now()}))

    def uplink_dev(self):
        rc, out = self.s.run(["ip", "route", "get", "1.1.1.1"])
        m = re.search(r"\bdev (\S+)", out)
        return m.group(1) if m else None

    @staticmethod
    def path_args(via):
        return ["--socks5-hostname", f"{SOCKS[0]}:{SOCKS[1]}"] if via == "satmux" else (["--interface", via] if via else [])

    def curl(self, url, via, fmt, extra=()):
        args = ["curl", "-s", "-o", "/dev/null", "--max-time", "20", "-w", fmt, *extra] + self.path_args(via)
        rc, out = self.s.run(args + [url], timeout=25)
        return out.strip() if rc == 0 else None

    def page(self, url, via):
        """One page load in ms, or None if the page itself did not load."""
        base = ["curl", "-s", "-L", "--max-time", "20", "-A", self.UA] + self.path_args(via)
        t0 = self.clock()
        rc, html = self.s.run(base + ["--compressed", "-w", "\n%{url_effective}", url], timeout=25)
        if rc in (2, 4):   # curl without zlib (OpenWrt): take the page uncompressed
            rc, html = self.s.run(base + ["-w", "\n%{url_effective}", url], timeout=25)
        if rc != 0:
            return None
        html, _, final = html.rpartition("\n")
        assets = page_assets(html, final.strip() or url)
        if assets:
            args = base + ["-Z", "--parallel-max", "6", "--max-filesize", "1000000",
                           "-H", "Accept-Encoding: gzip, deflate, br"]
            for a in assets:
                args += [a, "-o", "/dev/null"]
            self.s.run(args, timeout=30)   # a missing image does not fail the page, as in a browser
        return round((self.clock() - t0) * 1000)

    def pages(self, n=1):
        """{side: {page name: ms}}; the side that loads first alternates. n: progress steps in the whole test."""
        dev = self.uplink_dev()
        out = {"direct": {}, "satmux": {}}
        for i, (name, url) in enumerate(self.PAGES):
            self.progress("pages", 2 * i / n)
            order = (("direct", dev), ("satmux", "satmux")) if i % 2 == 0 else (("satmux", "satmux"), ("direct", dev))
            for side, via in order:
                out[side][name] = self.page(url, via)
        return out

    def web(self, via):
        times = []
        for u in self.WEB:
            v = self.curl(u, via, "%{time_appconnect}")
            if v:
                times.append(float(v) * 1000)
        return round(median(times)) if times else None

    def sock(self, host, port, via, tls=False):
        t0 = time.monotonic()
        if via == "satmux":
            s = socket.create_connection(SOCKS, timeout=15)
            s.sendall(b"\x05\x01\x00")
            if s.recv(2) != b"\x05\x00":
                raise OSError("socks")
            hb = host.encode()
            s.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + port.to_bytes(2, "big"))
            rep = s.recv(10)
            if len(rep) < 2 or rep[1] != 0:
                raise OSError("socks connect")
        else:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(15)
            if via:
                s.setsockopt(socket.SOL_SOCKET, 25, via.encode())   # SO_BINDTODEVICE
            s.connect((socket.gethostbyname(host), port))
        if tls:
            s = ssl.create_default_context().wrap_socket(s, server_hostname=host)
        s.recv(64)   # the greeting: SSH-2.0-..., * OK ...
        ms = (time.monotonic() - t0) * 1000
        s.close()
        return round(ms)

    def ssh(self, via):
        try:
            return self.sock(*self.SSH, via)
        except OSError:
            return None

    def mail(self, via):
        try:
            return self.sock(*self.MAIL, via, tls=True)
        except OSError:
            return None

    def quality_direct(self, dev):
        args = ["ping", "-c", "20", "-i", "0.2", "-W", "2"] + (["-I", dev] if dev else []) + ["1.1.1.1"]
        rc, out = self.s.run(args, timeout=40)
        return parse_ping(out)

    def quality_satmux(self):
        times, lost = [], 0
        for _ in range(20):
            v = self.curl(self.WEB[0], "satmux", "%{time_total}", ("--max-time", "5"))
            if v:
                times.append(float(v) * 1000)
            else:
                lost += 1
        jit = mean(abs(a - b) for a, b in zip(times, times[1:])) if len(times) > 2 else None
        lat = median(times) / 2 if times else None   # one request ≈ TLS reuse + request: two halves of a round trip
        return {"loss": round(lost * 5.0, 1), "jitter": round(jit, 1) if jit is not None else None, "latency": round(lat) if lat else None}

    def run(self):
        dev = self.uplink_dev()
        res = {"direct": {}, "satmux": {}}
        steps = [("web", lambda v: {"web": self.web(v)}), ("ssh", lambda v: {"ssh": self.ssh(v)}),
                 ("mail", lambda v: {"mail": self.mail(v)})]
        n = len(steps) * 2 + 2 + 2 * len(self.PAGES)
        for side, loads in self.pages(n).items():
            res[side]["pages"] = loads
        i = 2 * len(self.PAGES)
        for phase, fn in steps:
            for side, via in (("direct", dev), ("satmux", "satmux")):
                self.progress(phase, i / n)
                res[side].update(fn(via))
                i += 1
        self.progress("quality", i / n)
        res["direct"].update(self.quality_direct(dev))
        res["satmux"].update(self.quality_satmux())
        ups = self.r.uplinks(fresh=True)
        online = next((u for u in ups if u["state"] in ("online", "standby") and u["kind"] != "phone"), None) or next(
            (u for u in ups if u["state"] == "online"), {})
        name = online.get("ssid") or {"phone": online.get("name", "Phone"), "ethernet": "Ethernet"}.get(online.get("kind"), "Internet")
        doc = {"t": int(self.s.now()), "network": name, **res}
        hist = [doc] + jload(self.s, SPEEDTESTS, [])
        self.s.write(SPEEDTESTS, json.dumps(hist[:10]))
        self.s.write(SPEED_RUN, json.dumps({"running": False, "t": self.s.now()}))
        return doc


def parse_ping(out):
    loss = re.search(r"([\d.]+)% packet loss", out)
    rtt = re.search(r"= ([\d.]+)/([\d.]+)/([\d.]+)(?:/([\d.]+))? ms", out)
    res = {"loss": float(loss.group(1)) if loss else None, "latency": None, "jitter": None}
    if rtt:
        res["latency"] = round(float(rtt.group(2)))
        if rtt.group(4):
            res["jitter"] = round(float(rtt.group(4)), 1)
        else:   # busybox ping prints min/avg/max only: half the spread is a fair stand-in
            res["jitter"] = round((float(rtt.group(3)) - float(rtt.group(1))) / 2, 1)
    return res


# ---------------------------------------------------------------- CGI
def cookie(env, name):
    for part in env.get("HTTP_COOKIE", "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == name:
            return v
    return None


def handle(env, body, router=None):
    """One request -> (status, headers, body). Kept apart from stdin/stdout for tests."""
    r = router or Router()
    path = env.get("PATH_INFO", "").strip("/")
    method = env.get("REQUEST_METHOD", "GET")
    remote = env.get("REMOTE_ADDR", "")
    session = cookie(env, "satmux_session")
    headers = {"Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
    try:
        if method == "POST" and path == "signin":
            if r.client_network(remote) == "shared":
                raise ApiError("Not available on this network.", 403)
            data = json.loads(body or "{}")
            time.sleep(0.5)
            if not r.password_ok(data.get("password", "")):
                raise ApiError("Wrong password.", 403)
            tok = r.new_session()
            headers["Set-Cookie"] = f"satmux_session={tok}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_S}"
            return 200, headers, json.dumps({"ok": True})
        token = env.get("HTTP_X_SATMUX_TOKEN")
        try:
            r.authorize(remote, session, token, method)
        except ApiError as e:
            # Can't Connect: any device on the main network sees it and may choose, signed in or not
            blocked = e.status == 401 and r.client_network(remote) == "home" and r.blocked()
            if e.status == 401 and path == "state":
                doc = {"signin": True}
                if blocked:
                    doc.update(blocked=True, token=r.csrf(None), vpns=r.router_vpns())
                return 200, headers, json.dumps(doc)
            if not (blocked and method == "POST" and path in ("try_again", "use_direct", "use_vpn")
                    and hmac.compare_digest(str(token or ""), r.csrf(None))):
                raise
        if method == "GET" and path == "state":
            doc = r.state()
            doc["token"] = r.csrf(session if session in r.sessions() else None)
            return 200, headers, json.dumps(doc)
        if method == "GET" and path == "scan":
            q = dict(urllib.parse.parse_qsl(env.get("QUERY_STRING", "")))
            return 200, headers, json.dumps(r.scan(q.get("uplink", "wifi")))
        if method == "GET" and path == "diagnostics.txt":
            headers["Content-Type"] = "text/plain; charset=utf-8"
            headers["Content-Disposition"] = "attachment; filename=satmux-diagnostics.txt"
            return 200, headers, r.diagnostics_txt()
        if method == "POST":
            if len(body or "") > 16384:
                raise ApiError("Too large.", 413)
            data = json.loads(body or "{}")
            res = r.act(path, data, remote, session)
            if path == "setup_wifi":   # the password was just set: sign this browser in
                headers["Set-Cookie"] = f"satmux_session={r.new_session()}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_S}"
            return 200, headers, json.dumps(res)
        raise ApiError("Not found.", 404)
    except ApiError as e:
        return e.status, headers, json.dumps({"error": str(e)})
    except ValueError:
        return 400, headers, json.dumps({"error": "Bad request."})


REASON = {200: "OK", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 409: "Conflict",
          413: "Too Large"}


def cgi_main():
    env = dict(os.environ)
    n = int(env.get("CONTENT_LENGTH") or 0)
    body = sys.stdin.read(min(n, 20000)) if n else ""
    status, headers, out = handle(env, body)
    sys.stdout.write(f"Status: {status} {REASON.get(status, 'Error')}\r\n")
    for k, v in headers.items():
        sys.stdout.write(f"{k}: {v}\r\n")
    sys.stdout.write("\r\n" + out)


API_SOCK = "/var/run/satmux-api.sock"
API_PREFIX = "/cgi-bin/satmux-api"


def read_request(f):
    """One HTTP/1.x request from nginx (proxy_pass) -> (env, body) in CGI terms, or None.
    REMOTE_ADDR comes from X-Real-IP, which nginx sets; the socket is reachable only by root."""
    line = f.readline(4096).decode("latin-1").split()
    if len(line) != 3:
        return None
    method, target, _ = line
    env = {"REQUEST_METHOD": method}
    while True:
        h = f.readline(8192)
        if not h or h in (b"\r\n", b"\n"):
            break
        k, _, v = h.decode("latin-1").partition(":")
        k = k.strip().upper().replace("-", "_")
        if k in ("COOKIE", "X_SATMUX_TOKEN", "X_REAL_IP", "CONTENT_LENGTH"):
            env["HTTP_" + k] = v.strip()
    path, q, query = target.partition("?")
    env["PATH_INFO"] = path[len(API_PREFIX):] if path.startswith(API_PREFIX) else path
    if q:
        env["QUERY_STRING"] = query   # scan?uplink=wifi2
    env["REMOTE_ADDR"] = env.pop("HTTP_X_REAL_IP", "")
    n = int(env.pop("HTTP_CONTENT_LENGTH", "0") or 0)
    if n > 20000:
        return env, None
    return env, f.read(n).decode("utf-8", "replace") if n else ""


def serve_one(conn):
    try:
        conn.settimeout(330)
        f = conn.makefile("rb")
        req = read_request(f)
        if req is None:
            return
        env, body = req
        if body is None:
            status, headers, out = 413, {"Content-Type": "application/json"}, json.dumps({"error": "Too large."})
        else:
            status, headers, out = handle(env, body)
        data = out.encode()
        head = f"HTTP/1.0 {status} {REASON.get(status, 'Error')}\r\nContent-Length: {len(data)}\r\nConnection: close\r\n"
        head += "".join(f"{k}: {v}\r\n" for k, v in headers.items())
        conn.sendall(head.encode() + b"\r\n" + data)
    except (OSError, ValueError):
        pass
    finally:
        conn.close()


def serve(path=API_SOCK):
    """The API as a long-running process: nginx proxies /cgi-bin/satmux-api/ here, so a request no
    longer pays for starting Python (about 1.6 s on the MT7621). The CGI stays as the fallback."""
    import threading
    try:
        os.unlink(path)
    except OSError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old = os.umask(0o077)
    srv.bind(path)
    os.umask(old)
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=serve_one, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "sample":
        Router().sample()
        Router().watch()
    elif cmd == "airplane":
        Router().airplane(sys.argv[2:3] == ["on"])
    elif cmd == "speedtest":
        try:
            SpeedTest(Router()).run()
        finally:
            st = jload(Sys(), SPEED_RUN, {})
            if st.get("running"):
                Sys().write(SPEED_RUN, json.dumps({"running": False, "t": time.time()}))
    elif cmd == "serve":
        serve()
    else:
        cgi_main()
