"""Router web app API (/cgi-bin/satmux-api/<path>), the per-minute sampler and the speed test.

Everything that touches the router goes through `Sys` (uci, nft, ubus, files, commands), so the
logic runs and is tested off the router with a fake. Paths: GET state, GET scan, GET diagnostics.txt,
POST <action> with a JSON body. Also run as `routerapi.py sample` (cron, every minute: latency, saved
round trips and Can't Connect), `routerapi.py airplane on|off` (the side switch) and
`routerapi.py speedtest` (started by the speedtest action, detached).
"""
import fcntl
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
SIGNIN_DIR = STATE_DIR + "/signin"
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
USB_DRIVER_RUN = TMP + "/satmux-usb-driver.json"
REACH = TMP + "/satmux-reach.json"   # Satmux Can't Connect: {"state": ok | blocked | direct, ...}
PORTAL_STATE = TMP + "/satmux-portal.json"   # captive-portal redirect: {"state": off | on | offline}
SIGNIN_TRACE = TMP + "/satmux-signin-trace.json"   # redacted recording/replay trace for Diagnostics
SIGNIN_STATE = TMP + "/satmux-signin-state.json"   # per-uplink replay failure count
PLANE_WIFI = "/usr/share/satmux/plane-wifi.json"   # known in-flight Wi-Fi networks
PLANE_STATE = TMP + "/satmux-plane-state.json"     # per-uplink keepalive & satellite-gap backoff
PLANE_KEEPALIVE_URL = "http://connectivitycheck.gstatic.com/generate_204"
PLANE_KEEPALIVE_S = 240
PLANE_GAP_BASE_BACKOFF = 60
PLANE_GAP_MAX_BACKOFF = 600
PLANE_DESKTOP_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15"
SIGNIN_PROBE_URL = "http://captive.apple.com/hotspot-detect.html"
SIGNIN_REPLAY_TRIES = 2
SIGNIN_TRACE_MAX = 40
ROUTER_HOST = "satmux.router"
PORTAL_HOST = "portal.satmux.router"
ROUTER_ORIGIN = f"http://{ROUTER_HOST}"
PORTAL_ORIGIN = f"http://{PORTAL_HOST}"
PORTAL_PROXY_TTL = 900
PORTAL_PROXY_PREFIX = "/satmux/portal"
PORTAL_PROXY_MAX_HOSTS = 16
PORTAL_PROXY_BODY_MAX = 65536
SAMPLE_LOCK = TMP + "/satmux-sample.lock"
WATCH_INTERVAL = 5
WATCH_WINDOW = 50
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
AP_TXPOWER_SHORT = 4   # dBm for Short Wi-Fi Range: a few metres, clamped to hardware limits
AP_TXPOWER_MIN = 1   # never 0 (OpenWrt treats 0 as auto/max power)
SOCKS = ("127.0.0.1", 1080)
SESSION_S = 7 * 86400
UPLINKS = (("wifi", "wifi", "wwan"), ("wifi2", "wifi", "wwan2"), ("phone", "phone", "tethering"), ("ethernet", "ethernet", "wan"))
# The Wi-Fi uplinks: the built-in radios, and a USB Wi-Fi adapter's radio (a second uplink at once)
WIFI_RELOAD = "/usr/libexec/satmux/wifi-reload.sh"   # wifi reload, then our networks checked
USB_DRIVER = "/usr/libexec/satmux/usb-wifi-driver.sh"   # optional USB Wi-Fi driver (MT7610U on MG1300)
GUARD = "/usr/libexec/satmux/guard.sh"   # Can't Connect: block, direct <iface>, off
PORTAL = "/usr/libexec/satmux/portal.sh"   # captive-portal redirect: on, offline, off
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

    def run_bytes(self, args, input=None, timeout=20):
        try:
            data = input.encode("utf-8") if isinstance(input, str) else input
            p = subprocess.run(args, input=data, capture_output=True, timeout=timeout)
            return p.returncode, p.stdout
        except (OSError, subprocess.TimeoutExpired):
            return 127, b""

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
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, mode=0o700 if mode == 0o600 else 0o755, exist_ok=True)
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        try:
            os.fchmod(fd, mode)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)

    def list_dir(self, path):
        try:
            return sorted(os.listdir(path))
        except OSError:
            return []

    def remove(self, path):
        try:
            os.unlink(path)
        except OSError:
            pass

    def now(self):
        return time.time()

    def sleep(self, secs):
        self.__dict__.pop("_uci_memo", None)
        time.sleep(secs)

    def try_lock(self, path):
        locks = self.__dict__.setdefault("_locks", {})
        if path in locks:
            return False
        try:
            fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_CLOEXEC, 0o644)
        except OSError:
            return False
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            return False
        locks[path] = fd
        return True

    def unlock(self, path):
        fd = self.__dict__.get("_locks", {}).pop(path, None)
        if fd is not None:
            os.close(fd)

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


def iphone_preset(first_name):
    if not isinstance(first_name, str):
        return None
    name = first_name.strip()
    if not name:
        return None
    suffix = "’s iPhone"   # as an iPhone names its hotspot
    max_name = 27 - len(suffix.encode("utf-8"))
    raw = name.encode("utf-8")
    if len(raw) > max_name:
        name = raw[:max_name].decode("utf-8", "ignore").rstrip()
    return f"{name}{suffix}" if name else None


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


# ---------------------------------------------------------------- captive-portal proxy & replay helpers
PAYMENT_HOSTS = (
    "stripe.com", "paypal.com", "adyen.com", "braintreepayments.com", "braintreegateway.com",
    "checkout.com", "worldpay.com", "cybersource.com", "squareup.com", "authorize.net",
    "klarna.com", "alipay.com", "wechatpay.com", "pay.google.com", "pay.apple.com",
    "2checkout.com", "payu.com",
)
CARD_AUTOCOMPLETE = ("cc-number", "cc-csc", "cc-exp", "cc-exp-month", "cc-exp-year", "cc-name", "cc-type")
CARD_EXACT = ("exp", "cvc", "cvv", "cvv2", "csc", "pan", "card", "cc")
CARD_FLAT = (
    "ccnumber", "cardnumber", "cardno", "cardnum", "creditcard", "debitcard", "cardholder",
    "cardcode", "securitycode", "cvc", "cvv", "ccexp", "cardexp", "expmonth", "expyear",
    "expdate", "expiry", "expiration", "billingzip",
)
CARD_LABELS = (
    "card number", "credit card", "debit card", "cvv", "cvc", "security code",
    "expiration date", "expiry date",
)
SECRET_PARTS = ("pass", "pwd", "secret", "pin", "otp", "token", "auth", "key", "csrf")
TOKEN_PARTS = ("csrf", "xsrf", "_token", "authenticity_token", "nonce", "switch_token")
CAPTIVE_CHECK_HOSTS = (
    "captive.apple.com", "www.apple.com", "connectivitycheck.gstatic.com", "clients3.google.com",
    "www.msftconnecttest.com", "www.msftncsi.com", "detectportal.firefox.com",
)
CAPTIVE_CHECK_DOMAINS = (
    "apple.com", "google.com", "gstatic.com", "microsoft.com", "msftconnecttest.com",
    "firefox.com", "mozilla.org",
)
MULTI_TLDS = (
    "co.uk", "org.uk", "ac.uk", "com.sg", "com.au", "net.au", "co.jp", "co.nz",
    "com.hk", "com.cn", "com.tw", "com.br", "co.kr", "com.my", "co.in",
)
STRIP_RESP_HEADERS = frozenset((
    "set-cookie", "content-security-policy", "content-security-policy-report-only",
    "strict-transport-security", "x-frame-options", "transfer-encoding", "content-length",
    "content-encoding", "connection", "keep-alive", "upgrade", "alt-svc", "public-key-pins",
    "cross-origin-opener-policy", "cross-origin-embedder-policy", "cross-origin-resource-policy",
    "access-control-allow-origin", "access-control-allow-credentials",
))

# Airline replay recipes keyed by recipe id from plane-wifi.json.
PLANE_RECIPES = {
    "sq-krisworld": {"trim": True, "prefer_hint": True, "keepalive_s": 240},
    "tr-scoot": {"trim": True, "prefer_hint": True, "keepalive_s": 240},
    "mh-connect": {"trim": True, "prefer_hint": True, "keepalive_s": 240},
    "tg-skyconnect": {"trim": True, "prefer_hint": True, "keepalive_s": 240},
    "ga-wifi": {"trim": True, "prefer_hint": True, "keepalive_s": 240},
    "qf-free": {"trim": True, "prefer_hint": True, "keepalive_s": 240},
    "va-inflight": {"trim": True, "prefer_hint": True, "keepalive_s": 240},
    "nz-inflight": {"trim": True, "prefer_hint": True, "keepalive_s": 240},
    "cx-wifi": {"trim": True, "prefer_hint": True, "keepalive_s": 240},
    "br-evawifi": {"trim": True, "prefer_hint": True, "keepalive_s": 240},
    "jx-galactic": {"trim": True, "prefer_hint": False, "keepalive_s": 240},
    "nh-wifi": {"trim": True, "prefer_hint": True, "keepalive_s": 240},
    "jl-wifi": {"trim": True, "prefer_hint": True, "keepalive_s": 240},
    "zg-zipair": {"trim": True, "prefer_hint": True, "keepalive_s": 240},
    "ek-wifi": {"trim": True, "prefer_hint": True, "keepalive_s": 240},
    "ek-onair": {"trim": True, "prefer_hint": True, "keepalive_s": 240},
    "qr-oryx": {"trim": True, "prefer_hint": True, "keepalive_s": 240},
    "ey-wifi": {"trim": True, "prefer_hint": True, "keepalive_s": 240},
    "lh-flynet": {"trim": True, "prefer_hint": True, "keepalive_s": 180},
    "lx-connect": {"trim": True, "prefer_hint": True, "keepalive_s": 180},
    "os-flynet": {"trim": True, "prefer_hint": True, "keepalive_s": 180},
    "tk-wifi": {"trim": True, "prefer_hint": True, "keepalive_s": 180},
    "ay-nordicsky": {"trim": True, "prefer_hint": True, "keepalive_s": 240},
    "ua-united": {"trim": True, "prefer_hint": True, "keepalive_s": 240, "desktop_ua": True},
    "aa-inflight": {"trim": True, "prefer_hint": True, "keepalive_s": 240},
    "ac-wifi": {"trim": True, "prefer_hint": True, "keepalive_s": 240},
}


def ssid_glob_match(pattern, text):
    """Case-insensitive wildcard match supporting '*' (0+ chars) and '?' (1 char)."""
    p, t = (pattern or "").lower(), (text or "").lower()
    pi = ti = 0
    star = -1
    match = 0
    while ti < len(t):
        if pi < len(p) and (p[pi] == "?" or p[pi] == t[ti]):
            pi += 1
            ti += 1
        elif pi < len(p) and p[pi] == "*":
            star = pi
            match = ti
            pi += 1
        elif star != -1:
            pi = star + 1
            match += 1
            ti = match
        else:
            return False
    while pi < len(p) and p[pi] == "*":
        pi += 1
    return pi == len(p)


def signin_hash(ssid):
    return hashlib.sha256(ssid.encode()).hexdigest()[:16]


def signin_path(ssid):
    return f"{SIGNIN_DIR}/{signin_hash(ssid)}.json"


def proxy_session_path(uplink):
    return f"{TMP}/satmux-portal-proxy-{uplink}.json"


def url_host(url):
    u = (url or "").strip()
    if "://" in u:
        u = u.split("://", 1)[1]
    auth = u.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in auth:
        auth = auth.rsplit("@", 1)[1]
    if auth.startswith("["):
        return auth.split("]", 1)[0].lstrip("[").lower()
    return auth.split(":", 1)[0].lower()


def parse_url_parts(url):
    """Parse an http(s) URL into (scheme, host, port_str, path_and_query, fragment) or None."""
    u = (url or "").strip()
    if any(ord(c) <= 32 or ord(c) == 127 for c in u):
        return None
    scheme, sep, rest = u.partition("://")
    scheme = scheme.lower()
    if not sep or scheme not in ("http", "https"):
        return None
    base, hash_sep, frag = rest.partition("#")
    frag = ("#" + frag) if hash_sep else ""
    slash = base.find("/")
    qmark = base.find("?")
    cut = len(base)
    if slash >= 0:
        cut = min(cut, slash)
    if qmark >= 0:
        cut = min(cut, qmark)
    auth = base[:cut]
    tail = base[cut:]
    if not auth or "@" in auth or "\\" in auth:
        return None
    if auth.startswith("["):
        end = auth.find("]")
        if end < 0:
            return None
        host = auth[1:end].lower()
        after = auth[end + 1:]
        if after:
            if not after.startswith(":") or not after[1:].isdigit():
                return None
            port_str = after[1:]
        else:
            port_str = ""
    else:
        if ":" in auth:
            host, _, port_str = auth.rpartition(":")
            if not port_str.isdigit():
                return None
        else:
            host, port_str = auth, ""
        host = host.lower()
    if not host:
        return None
    if port_str:
        p = int(port_str)
        if p < 1 or p > 65535:
            return None
    if not tail:
        path_q = "/"
    elif tail.startswith("?"):
        path_q = "/" + tail
    else:
        path_q = tail
    return scheme, host, port_str, path_q, frag


def _is_private_ipv4(ip, lan_ip=""):
    o = ip.packed
    if (
        o[0] in (0, 10, 127)
        or (o[0] == 100 and 64 <= o[1] <= 127)
        or (o[0] == 169 and o[1] == 254)
        or (o[0] == 172 and 16 <= o[1] <= 31)
        or (o[0] == 192 and o[1] == 168)
        or o[0] >= 224
    ):
        return True
    if lan_ip:
        try:
            if ip in net24(lan_ip):
                return True
        except ValueError:
            pass
    try:
        if ip in net24(SHARED_NET):
            return True
    except ValueError:
        pass
    return False


def is_private_host(host, lan_ip=""):
    """True for loopback, RFC1918, link-local, CGNAT, multicast, local names, or router LANs."""
    h = (host or "").strip().lower().strip("[]").rstrip(".")
    if not h or any(c in h for c in " \t\r\n@/\\"):
        return True
    if h in ("localhost", ROUTER_HOST, PORTAL_HOST) or h.endswith(
        ("." + ROUTER_HOST, ".localhost", ".local", ".lan", ".internal")
    ):
        return True
    if ":" in h:
        try:
            v6 = ipaddress.IPv6Address(h)
        except ValueError:
            return True
        if v6.ipv4_mapped is not None:
            return _is_private_ipv4(v6.ipv4_mapped, lan_ip)
        b = v6.packed
        if v6.is_unspecified or v6.is_loopback or (b[0] & 0xfe) == 0xfc or (b[0] == 0xfe and (b[1] & 0xc0) == 0x80) or b[0] == 0xff:
            return True
        return False
    try:
        return _is_private_ipv4(ipaddress.IPv4Address(h), lan_ip)
    except ValueError:
        pass
    # Reject numeric IPv4 obfuscations (decimal/hex/octal like 2130706433, 0x7f000001, 127.1)
    labels = h.split(".")
    if labels and all(lbl.isdigit() or lbl.startswith("0x") for lbl in labels):
        return True
    return False


def registrable_domain(host):
    h = (host or "").strip().lower().strip("[]").rstrip(".")
    if not h or ":" in h:
        return h
    try:
        ipaddress.IPv4Address(h)
        return h
    except ValueError:
        pass
    labels = [x for x in h.split(".") if x]
    if len(labels) <= 2:
        return h
    tail2 = ".".join(labels[-2:])
    if tail2 in MULTI_TLDS and len(labels) >= 3:
        return ".".join(labels[-3:])
    return tail2


def host_allowed(host, allowed_hosts, allowed_domains, lan_ip=""):
    h = (host or "").strip().lower().strip("[]").rstrip(".")
    if not h or is_private_host(h, lan_ip):
        return False
    if h in (allowed_hosts or ()):
        return True
    dom = registrable_domain(h)
    return bool(dom and dom in (allowed_domains or ()))


def add_allowed_host(session, host, lan_ip=""):
    h = (host or "").strip().lower().strip("[]").rstrip(".")
    if not h or is_private_host(h, lan_ip):
        return
    hosts = session.setdefault("allowed_hosts", [])
    if h not in hosts and len(hosts) < PORTAL_PROXY_MAX_HOSTS:
        hosts.append(h)
    if h in CAPTIVE_CHECK_HOSTS:
        return
    dom = registrable_domain(h)
    doms = session.setdefault("allowed_domains", [])
    if dom and dom not in CAPTIVE_CHECK_DOMAINS and dom not in doms and len(doms) < PORTAL_PROXY_MAX_HOSTS:
        doms.append(dom)


def is_payment_host(url):
    h = url_host(url)
    if not h:
        return False
    if any(h == d or h.endswith("." + d) for d in PAYMENT_HOSTS):
        return True
    return h.startswith(("pay.", "payments.", "checkout.", "billing."))


def is_card_field(name, autocomplete="", label=""):
    ac = (autocomplete or "").lower().split()
    if any(t in CARD_AUTOCOMPLETE for t in ac):
        return True
    n = (name or "").lower().strip()
    if n in CARD_EXACT:
        return True
    flat = re.sub(r"[^a-z0-9]", "", n)
    if any(w in flat for w in CARD_FLAT):
        return True
    toks = [t for t in re.split(r"[^a-z0-9]+", n) if t]
    if any(t in ("exp", "cc", "cvc", "cvv", "csc") for t in toks):
        return True
    lbl = (label or "").lower()
    return any(w in lbl for w in CARD_LABELS)


def is_secret_field(name, input_type="", autocomplete=""):
    if (input_type or "").lower() == "password":
        return True
    ac = (autocomplete or "").lower().split()
    if any(t in ("current-password", "new-password", "one-time-code") for t in ac):
        return True
    if is_card_field(name, autocomplete):
        return True
    n = (name or "").lower()
    return any(w in n for w in SECRET_PARTS)


def is_token_name(name):
    n = (name or "").lower()
    return any(w in n for w in TOKEN_PARTS)


def redact_url(url):
    base, sep, q = (url or "").partition("?")
    if not sep:
        return base
    out = []
    for nv in q.split("&"):
        k, eq, _v = nv.partition("=")
        kl = k.lower()
        if eq and (is_secret_field(k) or any(w in kl for w in ("session", "sid", "sig", "voucher", "code"))):
            out.append(f"{k}=REDACTED")
        else:
            out.append(nv)
    return base + "?" + "&".join(out)


def resolve_url(base, href):
    h = (href or "").strip()
    if not h:
        return base or ""
    if h.startswith(("http://", "https://")):
        return h
    b = (base or "").strip()
    scheme, sep, rest = b.partition("://")
    if not sep:
        return h
    if h.startswith("//"):
        return f"{scheme}:{h}"
    auth, slash, path = rest.partition("/")
    origin = f"{scheme}://{auth}"
    if h.startswith("/"):
        return origin + h
    if h.startswith("?"):
        return b.partition("?")[0] + h
    p = ("/" + path).partition("?")[0]
    d = p.rsplit("/", 1)[0]
    return origin + d + "/" + h


def html_unescape(s):
    if "&" not in s:
        return s
    out = s.replace("&nbsp;", " ").replace("&quot;", '"').replace("&#39;", "'").replace("&#x27;", "'")
    out = out.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
    return out


def strip_tags(s):
    return " ".join(html_unescape(re.sub(r"<[^>]*>", " ", s or "")).split())


def parse_tag_attrs(s):
    """Parse HTML tag attributes (double-quoted, single-quoted, unquoted, or boolean)."""
    attrs = {}
    i, n = 0, len(s)
    while i < n:
        while i < n and s[i] in " \t\r\n/":
            i += 1
        if i >= n:
            break
        start = i
        while i < n and s[i] not in " \t\r\n=/>":
            i += 1
        key = s[start:i].lower()
        if not key:
            i += 1
            continue
        while i < n and s[i] in " \t\r\n":
            i += 1
        if i < n and s[i] == "=":
            i += 1
            while i < n and s[i] in " \t\r\n":
                i += 1
            if i < n and s[i] in ('"', "'"):
                q = s[i]
                i += 1
                vstart = i
                while i < n and s[i] != q:
                    i += 1
                val = s[vstart:i]
                if i < n:
                    i += 1
            else:
                vstart = i
                while i < n and s[i] not in " \t\r\n>":
                    i += 1
                val = s[vstart:i]
            attrs[key] = html_unescape(val)
        else:
            attrs[key] = ""
    return attrs


def urlencode_pairs(pairs):
    return "&".join(f"{urllib.parse.quote_plus(str(k))}={urllib.parse.quote_plus(str(v))}" for k, v in pairs)


def split_curl_reply(out):
    rest, _, eff = (out or "").rpartition("\n")
    body, _, code = rest.rpartition("\n")
    return body, code.strip(), eff.strip()


def parse_curl_http_response(raw):
    """Parse `curl -i` raw bytes into (status_code, [(lower_name, orig_name, value)], body_bytes)."""
    data = raw.encode("utf-8") if isinstance(raw, str) else (raw or b"")
    while data.startswith(b"HTTP/"):
        sep_idx = data.find(b"\r\n\r\n")
        sep_len = 4
        lf_idx = data.find(b"\n\n")
        if lf_idx >= 0 and (sep_idx < 0 or lf_idx < sep_idx):
            sep_idx, sep_len = lf_idx, 2
        if sep_idx < 0:
            return 0, [], b""
        head_bytes = data[:sep_idx]
        data = data[sep_idx + sep_len:]
        lines = head_bytes.decode("latin-1").splitlines()
        if not lines:
            return 0, [], data
        parts = lines[0].split()
        try:
            code = int(parts[1]) if len(parts) >= 2 else 0
        except ValueError:
            code = 0
        if 100 <= code < 200:
            continue
        hdrs = []
        for ln in lines[1:]:
            if ":" not in ln:
                continue
            k, _, v = ln.partition(":")
            hdrs.append((k.strip().lower(), k.strip(), v.strip()))
        return code, hdrs, data
    return 0, [], data


def proxy_url_for(raw_url, base_url, uplink, cap, allowed_hosts, allowed_domains, lan_ip=""):
    """Rewrite an http(s) or relative URL to an allowed portal host through /satmux/portal/<uplink>/<cap>/..."""
    s = (raw_url or "").strip()
    if not s or s.startswith(("#", PORTAL_PROXY_PREFIX + "/")):
        return raw_url
    low = s.lower()
    if low.startswith(("javascript:", "data:", "mailto:", "tel:", "blob:", "about:")):
        return raw_url
    resolved = resolve_url(base_url, s)
    parts = parse_url_parts(resolved)
    if not parts:
        return raw_url
    scheme, host, port_str, path_q, frag = parts
    if not host_allowed(host, allowed_hosts, allowed_domains, lan_ip):
        return raw_url
    hostport = f"[{host}]" if ":" in host else host
    if port_str:
        hostport += ":" + port_str
    return f"{PORTAL_PROXY_PREFIX}/{uplink}/{cap}/{scheme}/{hostport}{path_q}{frag}"


def decode_proxy_target(rest, query=""):
    """Decode `<scheme>/<hostport>/<path>` -> (scheme, host, hostport, full_url) or None."""
    scheme, sep, after = (rest or "").partition("/")
    scheme = scheme.lower()
    if not sep or scheme not in ("http", "https"):
        return None
    hostport, sep2, path_tail = after.partition("/")
    if not hostport:
        return None
    parts = parse_url_parts(f"{scheme}://{hostport}/")
    if not parts:
        return None
    _, host, port_str, _, _ = parts
    canon_hp = (f"[{host}]" if ":" in host else host) + (f":{port_str}" if port_str else "")
    path = "/" + path_tail if sep2 else "/"
    url = f"{scheme}://{canon_hp}{path}" + (f"?{query}" if query else "")
    return scheme, host, canon_hp, url


def scan_page_meta(body, base_url):
    """Scan HTML or JSON for payment indicators, hidden/CSRF tokens, and form action URLs."""
    text = body or ""
    payment = is_payment_host(base_url)
    hidden = {}
    meta_csrf, meta_csrf_name = "", ""
    form_actions = []
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            doc = json.loads(stripped)
        except ValueError:
            doc = None
        if isinstance(doc, dict):
            for k, v in doc.items():
                ks = str(k)
                if is_card_field(ks):
                    payment = True
                if isinstance(v, (str, int, float)) and is_token_name(ks):
                    hidden[ks] = str(v)
            if isinstance(doc.get("hidden"), dict):
                for hk, hv in doc["hidden"].items():
                    hidden[str(hk)] = str(hv)
        return {"payment": payment, "hidden": hidden, "meta_csrf": meta_csrf,
                "meta_csrf_name": meta_csrf_name, "form_actions": form_actions}

    for mm in re.finditer(r"<meta\b([^>]*)>", text, re.I):
        ma = parse_tag_attrs(mm.group(1))
        mn = ma.get("name", "").lower()
        if mn in ("csrf-token", "_csrf", "x-csrf-token", "csrf") and ma.get("content"):
            meta_csrf, meta_csrf_name = ma["content"], ma.get("name", "csrf_token")
            break
    for fm in re.finditer(r"<form\b([^>]*)>", text, re.I):
        fa = parse_tag_attrs(fm.group(1))
        act = resolve_url(base_url, fa.get("action", ""))
        if act:
            form_actions.append(act)
            if is_payment_host(act):
                payment = True
    for im in re.finditer(r"<(?:input|select)\b([^>]*)>", text, re.I):
        ia = parse_tag_attrs(im.group(1))
        nm = ia.get("name", "")
        t = (ia.get("type") or "text").lower()
        if is_card_field(nm, ia.get("autocomplete", ""), ia.get("placeholder", "")):
            payment = True
        if t == "hidden" and nm:
            hidden[nm] = ia.get("value", "")
    for lm in re.finditer(r"<label\b[^>]*>(.*?)</label>", text, re.I | re.S):
        if is_card_field("", "", strip_tags(lm.group(1))):
            payment = True
    return {"payment": payment, "hidden": hidden, "meta_csrf": meta_csrf,
            "meta_csrf_name": meta_csrf_name, "form_actions": form_actions}


def extract_live_tokens(body, base_url, step):
    """Re-fetch fresh hidden fields / CSRF token and live action URL from a refreshed portal page."""
    meta = scan_page_meta(body, base_url)
    if meta["payment"]:
        return None
    fresh = {}
    live_action = step.get("url", "")
    stripped = (body or "").lstrip()
    if stripped.startswith("{"):
        try:
            doc = json.loads(stripped)
        except ValueError:
            doc = None
        if isinstance(doc, dict):
            for k in step.get("hidden_names") or []:
                if k in doc and isinstance(doc[k], (str, int, float)):
                    fresh[k] = str(doc[k])
            if isinstance(doc.get("hidden"), dict):
                for k, v in doc["hidden"].items():
                    fresh[str(k)] = str(v)
            if "csrf_token" in doc and isinstance(doc["csrf_token"], str):
                fresh.setdefault("csrf_token", doc["csrf_token"])
    for k, v in (meta.get("hidden") or {}).items():
        fresh[k] = v
    for act in meta.get("form_actions") or []:
        if act == live_action:
            break
        if url_host(act) == url_host(live_action) and act.partition("?")[0] == live_action.partition("?")[0]:
            live_action = act
            break
    meta_csrf = meta.get("meta_csrf") or ""
    meta_name = meta.get("meta_csrf_name") or "csrf_token"
    if meta_csrf:
        matched = False
        for k in step.get("hidden_names") or []:
            kl = k.lower()
            if k not in fresh and ("csrf" in kl or "xsrf" in kl or "token" in kl):
                fresh[k] = meta_csrf
                matched = True
        if not matched and not any("csrf" in k.lower() for k in fresh):
            fresh[meta_name] = meta_csrf
    return fresh, live_action, meta_csrf


def _js_str(val):
    return json.dumps(val).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


PROXY_BAR_CSS = (
    "<style id=\"_smx_css\">"
    "#_smx_bar{position:sticky;top:0;z-index:2147483647;height:44px;padding:0 14px;"
    "display:flex;align-items:center;justify-content:space-between;box-sizing:border-box;"
    "background:#f2f2f7;color:#000;border-bottom:.5px solid #d1d1d6;"
    "font:15px/1 -apple-system,BlinkMacSystemFont,\"SF Pro Text\",system-ui,sans-serif;}"
    "#_smx_l{display:flex;align-items:center;gap:10px;font-weight:500;}"
    "#_smx_sw{width:44px;height:26px;border-radius:13px;border:0;background:#d1d1d6;"
    "position:relative;padding:0;cursor:pointer;flex:none;transition:background .2s;}"
    "#_smx_sw::after{content:\"\";position:absolute;top:2px;left:2px;width:22px;height:22px;"
    "border-radius:50%;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.22);transition:left .2s;}"
    "#_smx_sw[aria-pressed=true]{background:#2fb34d;}"
    "#_smx_sw[aria-pressed=true]::after{left:20px;}"
    "#_smx_done{border:0;background:none;color:#0a66d6;font:600 16px/1 inherit;padding:8px 0 8px 12px;cursor:pointer;}"
    "@media(prefers-color-scheme:dark){#_smx_bar{background:#1c1c1e;color:#fff;border-bottom-color:#38383a;}"
    "#_smx_sw{background:#39393d;}#_smx_sw[aria-pressed=true]{background:#30d158;}#_smx_done{color:#3d8bfd;}}"
    "</style>"
)


def proxy_inject_script(base_url, uplink, cap, allowed_hosts, allowed_domains):
    prefix = f"{PORTAL_PROXY_PREFIX}/{uplink}/{cap}"
    return (
        f"<script data-satmux=\"1\">(function(){{"
        f"var P={_js_str(prefix)},B={_js_str(base_url)},"
        f"H={_js_str(list(allowed_hosts or []))},D={_js_str(list(allowed_domains or []))};"
        "var rf=window.fetch?window.fetch.bind(window):null;"
        "function reg(h){var p=h.split('.');if(p.length<=2)return h;var t=p.slice(-2).join('.');"
        "return /^(co\\.uk|org\\.uk|ac\\.uk|com\\.sg|com\\.au|net\\.au|co\\.jp|co\\.nz|"
        "com\\.hk|com\\.cn|com\\.tw|com\\.br|co\\.kr|com\\.my|co\\.in)$/.test(t)&&p.length>=3?p.slice(-3).join('.'):t;}"
        "function ok(h){h=(h||'').toLowerCase().replace(/\\.$/,'');return H.indexOf(h)>=0||D.indexOf(reg(h))>=0;}"
        "function W(u){if(u==null)return u;var s=String(u).trim();"
        "if(!s||s[0]=='#'||s.indexOf(P+'/')===0||"
        "/^(javascript|data|mailto|tel|blob|about):/i.test(s))return u;"
        "var o=location.origin;if(s.indexOf(o+P+'/')===0)return u;"
        "if(s.indexOf(o+'/')===0&&s.indexOf(o+'/satmux/')!==0)s=s.slice(o.length);"
        "try{var x=new URL(s,B);if((x.protocol==='http:'||x.protocol==='https:')&&ok(x.hostname))"
        "return P+'/'+x.protocol.slice(0,-1)+'/'+x.host+x.pathname+x.search+x.hash;}catch(e){}return u;}"
        "window.__smxW=W;"
        "if(rf){window.fetch=function(i,o){if(typeof Request!=='undefined'&&i instanceof Request){"
        "var nu=W(i.url);if(nu!==i.url)i=new Request(nu,i);}else{i=W(i);}return rf(i,o);};}"
        "var xo=XMLHttpRequest.prototype.open;"
        "XMLHttpRequest.prototype.open=function(m,u){var a=[].slice.call(arguments);a[1]=W(u);return xo.apply(this,a);};"
        "var fd=Object.getOwnPropertyDescriptor(HTMLFormElement.prototype,'action');"
        "if(fd&&fd.set){Object.defineProperty(HTMLFormElement.prototype,'action',{configurable:true,"
        "get:function(){return fd.get.call(this);},set:function(v){fd.set.call(this,W(v));}});}"
        "var fs=HTMLFormElement.prototype.submit;"
        "HTMLFormElement.prototype.submit=function(){var a=this.getAttribute('action');"
        "this.setAttribute('action',W(a||B));return fs.call(this);};"
        "document.addEventListener('submit',function(e){var f=e.target;"
        "if(f&&f.tagName==='FORM'){var a=f.getAttribute('action');f.setAttribute('action',W(a||B));}},true);"
        "document.addEventListener('click',function(e){var a=e.target&&e.target.closest?"
        "e.target.closest('a[href]'):null;if(!a||a.closest('#_smx_bar'))return;"
        "var h=a.getAttribute('href'),n=W(h);if(n!==h)a.setAttribute('href',n);if(a.target==='_blank')a.target='_self';},true);"
        "window.open=function(u){if(u)location.assign(W(u));return window;};"
        "try{var la=Location.prototype.assign;if(la)Location.prototype.assign=function(u){return la.call(this,W(u));};"
        "var lr=Location.prototype.replace;if(lr)Location.prototype.replace=function(u){return lr.call(this,W(u));};}catch(e){}"
        "document.addEventListener('DOMContentLoaded',function(){var b=document.getElementById('_smx_bar');if(!b)return;"
        "if(window.self!==window.top){b.remove();return;}"
        "var sw=document.getElementById('_smx_sw'),dn=document.getElementById('_smx_done');"
        "if(sw)sw.onclick=function(){var on=sw.getAttribute('aria-pressed')!=='true';"
        "sw.setAttribute('aria-pressed',on?'true':'false');"
        "if(rf)rf(P+'/_bar/remember',{method:'POST',credentials:'omit',"
        "headers:{'Content-Type':'application/json'},body:JSON.stringify({remember:on})});};"
        f"if(dn)dn.onclick=function(){{dn.disabled=true;var go=function(){{location.href={_js_str(ROUTER_ORIGIN + '/satmux/')};}};"
        "if(rf)rf(P+'/_bar/done',{method:'POST',credentials:'omit',"
        "headers:{'Content-Type':'application/json'},body:'{}'}).then(go,go);else go();};"
        "});})();</script>"
    )


def proxy_bar_html(remember):
    pressed = "true" if remember else "false"
    return (
        f"<div id=\"_smx_bar\"><div id=\"_smx_l\"><span>Remember Sign-In</span>"
        f"<button id=\"_smx_sw\" type=\"button\" aria-pressed=\"{pressed}\" aria-label=\"Remember Sign-In\"></button>"
        f"</div><button id=\"_smx_done\" type=\"button\">Done</button></div>"
    )


ATTR_URL_RE = re.compile(
    r"""(\b(?:href|src|action|formaction|poster)\s*=\s*)(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))""",
    re.I,
)
TARGET_BLANK_RE = re.compile(r"""\btarget\s*=\s*(?:"_blank"|'_blank'|_blank\b)""", re.I)
META_CSP_RE = re.compile(r"""<meta\b[^>]*http-equiv\s*=\s*["']?content-security-policy(?:-report-only)?["']?[^>]*>""", re.I)
META_REFRESH_RE = re.compile(
    r"""(<meta\b[^>]*http-equiv\s*=\s*["']?refresh["']?[^>]*content\s*=\s*["']?\s*\d+\s*;\s*url=)([^"'>\s]+)""",
    re.I,
)
CSS_URL_RE = re.compile(r"""url\(\s*(?:"([^"]*)"|'([^']*)'|([^)'"\s]+))\s*\)""", re.I)


def rewrite_html(html, base_url, uplink, cap, session, lan_ip=""):
    """Rewrite portal links/forms/assets through the proxy, inject the JS wrapper and thin top bar."""
    allowed_hosts = session.get("allowed_hosts") or []
    allowed_domains = session.get("allowed_domains") or []
    out = META_CSP_RE.sub("", html or "")

    def repl_attr(m):
        prefix = m.group(1)
        if m.group(2) is not None:
            val, q = m.group(2), '"'
        elif m.group(3) is not None:
            val, q = m.group(3), "'"
        else:
            val, q = m.group(4), '"'
        rewritten = proxy_url_for(html_unescape(val), base_url, uplink, cap, allowed_hosts, allowed_domains, lan_ip)
        safe = rewritten.replace("&", "&amp;").replace('"', "&quot;") if q == '"' else rewritten.replace("&", "&amp;").replace("'", "&#39;")
        return f"{prefix}{q}{safe}{q}"

    def repl_tag(m):
        tag = m.group(0)
        tlow = tag[:12].lower()
        if tlow.startswith(("<!--", "</")):
            return tag
        tag = ATTR_URL_RE.sub(repl_attr, tag)
        tag = TARGET_BLANK_RE.sub('target="_self"', tag)
        return tag

    out = re.sub(r"<[^>]+>", repl_tag, out)
    out = META_REFRESH_RE.sub(
        lambda m: m.group(1) + proxy_url_for(html_unescape(m.group(2)), base_url, uplink, cap, allowed_hosts, allowed_domains, lan_ip),
        out,
    )
    head_inject = PROXY_BAR_CSS + proxy_inject_script(base_url, uplink, cap, allowed_hosts, allowed_domains)
    bar = proxy_bar_html(session.get("remember", True))
    hm = re.search(r"<head\b[^>]*>", out, re.I)
    if hm:
        out = out[:hm.end()] + head_inject + out[hm.end():]
    else:
        out = head_inject + out
    bm = re.search(r"<body\b[^>]*>", out, re.I)
    if bm:
        out = out[:bm.end()] + bar + out[bm.end():]
    else:
        out = out + bar
    return out


def rewrite_css(css, base_url, uplink, cap, session, lan_ip=""):
    allowed_hosts = session.get("allowed_hosts") or []
    allowed_domains = session.get("allowed_domains") or []

    def repl(m):
        val = m.group(1) if m.group(1) is not None else (m.group(2) if m.group(2) is not None else m.group(3))
        nw = proxy_url_for(val, base_url, uplink, cap, allowed_hosts, allowed_domains, lan_ip)
        return f'url("{nw}")'

    return CSS_URL_RE.sub(repl, css or "")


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
        out = {"home": None, "home_hidden": False, "shared": None, "shared_hidden": False,
               "shared_enabled": False, "sta": None, "sta2": None}
        for name, sec in w.items():
            sname = name.split(".")[1]
            if sname.startswith("satmux_home_"):
                if out["home"] is None:
                    out["home"] = sec.get("ssid")
                out["home_hidden"] = out["home_hidden"] or sec.get("hidden") == "1"
            elif sname.startswith("satmux_shared_"):
                out["shared"] = out["shared"] or sec.get("ssid")
                out["shared_hidden"] = out["shared_hidden"] or sec.get("hidden") == "1"
                out["shared_enabled"] = out["shared_enabled"] or sec.get("disabled", "0") != "1"
            elif sname == "satmux_sta":
                out["sta"] = sec
            elif sname == "satmux_sta2":
                out["sta2"] = sec
        return out

    def name_presets(self, first_name=None):
        """Phone-hotspot-style Wi-Fi name suggestions for this router."""
        h = hashlib.sha256(f"satmux-ap:{self.serial()}".encode()).digest()
        digits = ((h[0] << 8) | h[1]) % 10000
        out = ["Pixel 9", "Galaxy S24", f"AndroidAP_{digits:04d}"]
        iphone = iphone_preset(first_name)
        if iphone:
            out.append(iphone)
        return out

    def wifi_range(self):
        """Wi-Fi Range setting: 'normal' (default) or 'short'."""
        return "short" if self.opt("satmux.main.wifi_range") == "short" else "normal"

    def short_txpower(self, radio):
        """Low transmit power for Short Wi-Fi Range, clamped to the radio's hardware limits."""
        rc, out = self.s.run(["ubus", "call", "iwinfo", "txpowerlist", json.dumps({"device": radio})], timeout=5)
        if rc == 0 and out:
            try:
                rows = json.loads(out).get("results", [])
                vals = sorted({int(x["dbm"]) for x in rows
                               if isinstance(x, dict) and not isinstance(x.get("dbm"), bool)
                               and isinstance(x.get("dbm"), (int, float))
                               and int(x["dbm"]) >= AP_TXPOWER_MIN})
                if vals:
                    return min(vals, key=lambda v: (abs(v - AP_TXPOWER_SHORT), v))
            except (ValueError, TypeError):
                pass
        return AP_TXPOWER_SHORT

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
        not joined), 2.4 GHz when it is on 5 GHz. In Short Wi-Fi Range, our networks run on 5 GHz at lower power
        (2.4 GHz APs off), or on 2.4 GHz when the uplink is on 5 GHz: the uplink's radio keeps full power."""
        radios, w = self.radios(), self.s.uci_show("wireless")
        if not radios:
            return
        short = self.wifi_range() == "short"
        radio5 = next((r for r in radios if self.radio_band(r) == 5), None)
        if short and radio5 and radio5 != sta:   # never the uplink's radio: it keeps full power
            ap = radio5
        elif sta in radios and len(radios) > 1:
            ap = next(r for r in radios if r != sta)
        else:
            ap = radio5 or radios[0]
        # Airplane Mode (the side switch) turns them off too; the uplink and Ethernet stay up
        on = self.flag("satmux.main.wifi") and not self.flag("satmux.main.airplane", False)
        shared = self.flag("satmux.main.shared_wifi", self.ssids()["shared_enabled"]) and self.has_home()
        for r in radios:
            for net, want in (("home", on), ("shared", on and shared)):
                if f"wireless.satmux_{net}_{r}" in w:
                    self.s.uci("set", f"wireless.satmux_{net}_{r}.disabled={'0' if want and r == ap else '1'}")
            if r == ap and r != sta:
                tx = self.short_txpower(r) if short else AP_TXPOWER
                self.s.uci("set", f"wireless.{r}.txpower={tx}")
            elif "txpower" in w.get(f"wireless.{r}", {}):
                self.s.uci("delete", f"wireless.{r}.txpower")

    def apply_wifi_range(self):
        """Apply persisted satmux.main.wifi_range on boot/init; commit and reload only if changed."""
        before = self.s.uci_show("wireless")
        if not any(k.startswith("wireless.satmux_home_") for k in before):
            return False
        self.place_aps(self.sta_radio())
        after = self.s.uci_show("wireless")
        if after != before:
            self.commit("wireless")
            self.s.spawn([WIFI_RELOAD])
            return True
        return False

    def usb_radio(self):
        """A USB Wi-Fi adapter's radio (the second Wi-Fi uplink), or None."""
        found = sorted(n.split(".")[1] for n, s in self.s.uci_show("wireless").items()
                       if s.get(".type") == "wifi-device" and "usb" in s.get("path", ""))
        return found[0] if found else None

    def sta_mac(self, uplink):
        """Stable MAC for a Wi-Fi uplink (satmux_sta / satmux_sta2): never randomized.
        Keeps an existing concrete uci macaddr, else a persisted one in satmux.main,
        else derives a deterministic locally-administered unicast MAC from the router's serial."""
        sec, _ = STA[uplink]
        opt = "sta2_mac" if uplink == "wifi2" else "sta_mac"
        for cand in (self.opt(f"wireless.{sec}.macaddr"), self.opt(f"satmux.main.{opt}")):
            if cand and mac_ok(cand):
                return cand.lower()
        h = hashlib.sha256(f"satmux-mac:{self.serial()}:{uplink}".encode()).digest()
        b = bytearray(h[:6])
        b[0] = (b[0] & 0xFE) | 0x02
        return ":".join(f"{x:02x}" for x in b)

    # ---- known plane Wi-Fi networks, auto-join & plane mode
    def plane_wifi_entries(self):
        doc = jload(self.s, PLANE_WIFI, None)
        if isinstance(doc, list):
            return [e for e in doc if isinstance(e, dict) and e.get("ssid")]
        if isinstance(doc, dict):
            items = doc.get("networks") or doc.get("entries") or []
            return [e for e in items if isinstance(e, dict) and e.get("ssid")]
        return []

    def plane_wifi(self, ssid):
        if not ssid:
            return None
        entries = self.plane_wifi_entries()
        if not entries:
            return None
        low = ssid.lower()
        for e in entries:
            pat = str(e.get("ssid") or "")
            if "*" not in pat and "?" not in pat and pat.lower() == low:
                return e
        for e in entries:
            pat = str(e.get("ssid") or "")
            if ("*" in pat or "?" in pat) and ssid_glob_match(pat, ssid):
                return e
        return None

    def plane_recipe(self, ssid, fallback_id=""):
        entry = self.plane_wifi(ssid)
        rid = str((entry.get("recipe") if entry else "") or fallback_id or "")
        cfg = PLANE_RECIPES.get(rid, {}) if rid else {}
        hint = str((entry.get("portal") if entry else "") or "")
        return rid, cfg, hint

    def _plane_state(self):
        st = jload(self.s, PLANE_STATE, {})
        return st if isinstance(st, dict) else {}

    def _in_plane_gap(self, st_map, uid, ssid, now):
        cur = st_map.get(f"{uid}:{ssid}")
        if not isinstance(cur, dict):
            return False
        return int(cur.get("gap_fails") or 0) > 0 and now < float(cur.get("next_probe_at") or 0)

    def _record_plane_gap(self, st_map, uid, ssid, now):
        key = f"{uid}:{ssid}"
        cur = st_map.get(key) if isinstance(st_map.get(key), dict) else {}
        fails = int(cur.get("gap_fails") or 0) + 1
        since = int(cur.get("gap_since") or 0) or int(now)
        delay = min(PLANE_GAP_MAX_BACKOFF, PLANE_GAP_BASE_BACKOFF * (1 << min(fails - 1, 10)))
        st_map[key] = {
            "keepalive_at": int(cur.get("keepalive_at") or 0),
            "gap_since": since,
            "gap_fails": fails,
            "next_probe_at": int(now) + delay,
        }

    def _plane_state_clear(self, uplink=None, ssid=None):
        st = self._plane_state()
        if not st:
            return
        changed = False
        for k in list(st):
            if (uplink and k.startswith(uplink + ":")) or (ssid and k.endswith(":" + ssid)):
                del st[k]
                changed = True
        if changed:
            self.s.write(PLANE_STATE, json.dumps(st))

    def known_network_entries(self):
        out = {}
        for sec in self.s.uci_show("satmux").values():
            if sec.get(".type") == "network" and sec.get("ssid"):
                out[sec["ssid"]] = sec.get("key", "")
        return out

    def _join_uplink_cfg(self, uplink, ssid, pw, radio, save_known=True):
        sec, network = STA[uplink]
        mac = self.sta_mac(uplink)
        mac_opt = "sta2_mac" if uplink == "wifi2" else "sta_mac"
        for k, v in (("", "wifi-iface"), ("device", radio), ("mode", "sta"), ("network", network), ("ssid", ssid),
                     ("encryption", "psk2" if pw else "none"), ("macaddr", mac), ("disabled", "0")):
            self.s.uci("set", f"wireless.{sec}{'.' + k if k else ''}={v}")
        self.s.uci("set", f"satmux.main.{mac_opt}={mac}")
        if pw:
            self.s.uci("set", f"wireless.{sec}.key={pw}")
        else:
            self.s.uci("delete", f"wireless.{sec}.key")
        if uplink == "wifi2":
            self.s.uci("set", f"wireless.{radio}.disabled=0")
        else:
            self.place_aps(radio)
        if save_known and ssid not in self.known_networks():
            nsec = "net_" + hashlib.sha1(ssid.encode()).hexdigest()[:10]
            self.s.uci("set", f"satmux.{nsec}=network")
            self.s.uci("set", f"satmux.{nsec}.ssid={ssid}")
            if pw:
                self.s.uci("set", f"satmux.{nsec}.key={pw}")
        self.commit("wireless", "satmux")
        self._portal_proxy_close(uplink)
        self._plane_state_clear(uplink=uplink)
        self.s.write(UPLINK_CACHE, "{}")
        self.s.spawn([WIFI_RELOAD])

    def auto_join_plane(self):
        """When Wi-Fi uplinks are down and Join Plane Wi-Fi Automatically is on, scan and join
        the strongest open known plane SSID (kind == 'internet'), built-in Wi-Fi first then USB Wi-Fi.
        Never joins intranet-only networks; respects existing user choices and join_known."""
        if not self.flag("satmux.main.join_plane", True):
            return None
        if not self.plane_wifi_entries():
            return None
        if self.login_status() or self.reach().get("state", "ok") in ("blocked", "direct"):
            return None
        usb = self.usb_radio()
        for uid, (_, iface) in STA.items():
            if uid == "wifi2" and not usb:
                continue
            dev, up = self.iface_device(iface)
            if dev and up:
                return None
        known_map = self.known_network_entries()
        join_known = self.flag("satmux.main.join_known", True)
        uplink_order = []
        if self.radios():
            uplink_order.append("wifi")
        if usb:
            uplink_order.append("wifi2")
        for uid in uplink_order:
            sec, _ = STA[uid]
            cur_ssid = self.opt(f"wireless.{sec}.ssid", "")
            cur_disabled = self.opt(f"wireless.{sec}.disabled", "0") == "1"
            nets = (self.scan(uid) or {}).get("networks") or []
            if not nets:
                continue
            # Existing user choice on this uplink still in range: keep it.
            if cur_ssid and not cur_disabled and any(n.get("ssid") == cur_ssid for n in nets):
                return None
            # User-joined known networks win when join_known is on.
            if join_known and known_map:
                known_hits = [
                    n for n in nets
                    if n.get("ssid") in known_map
                    and (not n.get("secure") or bool(known_map.get(n.get("ssid"))))
                    and (self.plane_wifi(n.get("ssid")) or {}).get("kind") != "intranet-only"
                ]
                if known_hits:
                    best_k = max(known_hits, key=lambda n: n.get("signal", 0))
                    k_ssid = best_k["ssid"]
                    k_pw = known_map.get(k_ssid, "")
                    if cur_ssid == k_ssid and not cur_disabled:
                        return None
                    if uid == "wifi2":
                        radio = usb
                    else:
                        radios = self.radios()
                        radio = next((r for r in radios if self.radio_band(r) == best_k.get("band")), radios[0])
                    self._join_uplink_cfg(uid, k_ssid, k_pw, radio, save_known=False)
                    return {"uplink": uid, "ssid": k_ssid, "known": True}
            # Otherwise pick the strongest open internet plane network.
            plane_hits = []
            for n in nets:
                if n.get("secure"):
                    continue
                p = self.plane_wifi(n.get("ssid", ""))
                if p and p.get("kind") == "internet":
                    plane_hits.append((n, p))
            if not plane_hits:
                continue
            best_n, best_p = max(plane_hits, key=lambda pair: pair[0].get("signal", 0))
            p_ssid = best_n["ssid"]
            if cur_ssid == p_ssid and not cur_disabled:
                return None
            if uid == "wifi2":
                radio = usb
            else:
                radios = self.radios()
                radio = next((r for r in radios if self.radio_band(r) == best_n.get("band")), radios[0])
            self._join_uplink_cfg(uid, p_ssid, "", radio, save_known=False)
            self.s.run(["logger", "-t", "satmux", f"joined plane Wi-Fi {p_ssid} ({best_p.get('airline', '')})"])
            return {"uplink": uid, "ssid": p_ssid, "airline": best_p.get("airline", "")}
        return None

    def plane_maintain(self):
        """Maintain known plane Wi-Fi uplinks during watch():
        - Intranet-only planes: never probe or replay.
        - Satellite gap (probe timeout, no portal redirect): exponential backoff until probes answer.
        - Online: send a light keepalive every few minutes to prevent idle sign-outs."""
        if not self.plane_wifi_entries():
            return {}
        now = self.s.now()
        usb = self.usb_radio()
        st_map = self._plane_state()
        dirty = False
        probed = {}
        in_login = self.login_status()
        for uid, (sec, iface) in STA.items():
            if uid == "wifi2" and not usb:
                continue
            ssid = self.opt(f"wireless.{sec}.ssid", "")
            plane = self.plane_wifi(ssid)
            if not plane:
                continue
            dev, up = self.iface_device(iface)
            if not dev or not up:
                continue
            if plane.get("kind") == "intranet-only":
                probed[uid] = "intranet"
                continue
            if in_login and (in_login.get("dev") == dev or in_login.get("uplink") == uid):
                continue
            key = f"{uid}:{ssid}"
            cur = st_map.get(key) if isinstance(st_map.get(key), dict) else {}
            gap_fails = int(cur.get("gap_fails") or 0)
            next_probe = int(cur.get("next_probe_at") or 0)
            if gap_fails > 0 and now < next_probe:
                probed[uid] = "gap"
                continue
            self.clear_offline_dns()
            cap = self.captive(dev)
            if cap == "down":
                self._record_plane_gap(st_map, uid, ssid, now)
                dirty = True
                probed[uid] = "gap"
            elif cap == "portal":
                probed[uid] = "portal"
                if gap_fails > 0 or int(cur.get("gap_since") or 0) or next_probe:
                    st_map[key] = {"keepalive_at": int(cur.get("keepalive_at") or 0), "gap_since": 0, "gap_fails": 0, "next_probe_at": 0}
                    dirty = True
            else:
                probed[uid] = "online"
                _, rcfg, _ = self.plane_recipe(ssid)
                ka_interval = int(rcfg.get("keepalive_s") or PLANE_KEEPALIVE_S)
                ka_at = int(cur.get("keepalive_at") or 0)
                if ka_at == 0:
                    ka_at = int(now)
                    dirty = True
                elif (now - ka_at) >= ka_interval:
                    self.s.run(["curl", "-s", "-I", "-o", "/dev/null", "--interface", dev,
                                "--max-time", "6", PLANE_KEEPALIVE_URL], timeout=8)
                    ka_at = int(now)
                    dirty = True
                if gap_fails > 0 or int(cur.get("gap_since") or 0) or next_probe or dirty:
                    st_map[key] = {"keepalive_at": ka_at, "gap_since": 0, "gap_fails": 0, "next_probe_at": 0}
                    dirty = True
        if dirty:
            self.s.write(PLANE_STATE, json.dumps(st_map))
        return probed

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

    def usb_driver_check(self):
        rc, out = self.s.run([USB_DRIVER, "check"])
        if rc == 0:
            try:
                doc = json.loads(out)
            except ValueError:
                doc = None
            if isinstance(doc, dict):
                return {"supported": bool(doc.get("supported")), "installed": bool(doc.get("installed")),
                        "needs_driver": bool(doc.get("needs_driver")), "reason": str(doc.get("reason") or "")}
        return {"supported": False, "installed": False, "needs_driver": False, "reason": ""}

    def usb_driver_busy(self):
        st = jload(self.s, USB_DRIVER_RUN, {})
        return bool(st.get("busy")) and st.get("t", 0) > self.s.now() - 600

    def uplinks(self, fresh=False):
        return self._uplinks(fresh, None)

    def _uplinks(self, fresh=False, drv=None):
        cache = jload(self.s, UPLINK_CACHE, {})
        if not fresh and cache.get("t", 0) > self.s.now() - 15:
            return cache["uplinks"]
        login = self.login_status()
        ssids = self.ssids()
        usb = self.usb_radio()
        status = jload(self.s, STATUS, {})
        now = self.s.now()
        plane_st = self._plane_state()
        out = []
        for uid, kind, iface in UPLINKS:
            if uid == "wifi2" and not usb:
                d = drv if drv is not None else self.usb_driver_check()
                if d["needs_driver"]:
                    out.append({"id": "wifi2", "kind": "wifi", "state": "down", "ssid": "", "secure": False,
                                "connections": 0, "needs_driver": True})
                continue
            dev, up = self.iface_device(iface)
            u = {"id": uid, "kind": kind, "state": "down"}
            plane = None
            ssid = ""
            if kind == "wifi":
                sta = ssids["sta2" if uid == "wifi2" else "sta"] or {}
                ssid = sta.get("ssid", "")
                u.update(ssid=ssid, secure=sta.get("encryption", "none") != "none", connections=0,
                         remembered=bool(ssid and self.has_signin(ssid)))
                plane = self.plane_wifi(ssid)
                if plane:
                    u["airline"] = plane.get("airline", "")
                    u["plane_kind"] = plane.get("kind", "internet")
            if kind == "phone":
                u.update(name=self.opt("satmux.main.phone_name", "Phone"), plugged=bool(dev), today=self.daily().get("phone_bytes", 0))
            if dev and up:
                if plane and plane.get("kind") == "intranet-only":
                    u["state"] = "intranet"
                elif plane and self._in_plane_gap(plane_st, uid, ssid, now):
                    u["state"] = "down"
                    u["satellite_gap"] = True
                else:
                    self.clear_offline_dns()
                    u["state"] = self.captive(dev)
                    u["connections"] = (status.get("uplinks", {}).get(dev) or {}).get("carriers", 0)
                    if u["state"] == "online" and status.get("rtt_ms"):
                        u["latency_ms"] = status["rtt_ms"]
            if login and ((dev and login.get("dev") == dev) or login.get("uplink") == uid):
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
        if rc == 0 and len(parts) in (2, 3):
            res = {"dev": parts[0], "seconds": int(parts[1])}
            if len(parts) == 3:
                uid = next((u for u, _, i in UPLINKS if i == parts[2]), None)
                if uid:
                    res["uplink"] = uid
            return res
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

    # ---- captive-portal redirect: open the router page by itself when offline or sign-in needed
    def portal_state(self):
        return jload(self.s, PORTAL_STATE, {}).get("state", "off")

    def set_portal(self, want):
        if want == self.portal_state():
            return want
        self.s.write(PORTAL_STATE, json.dumps({"state": want}))
        self.s.spawn([PORTAL, want])
        return want

    def clear_offline_dns(self):
        """Drop offline dnsmasq check-host entries before probing an uplink that just came up."""
        if self.portal_state() == "offline":
            self.s.run([PORTAL, "on"])
            self.s.write(PORTAL_STATE, json.dumps({"state": "on"}))

    def sync_portal(self, fresh=False, probed=None):
        """Turn the captive-portal redirect on when offline or an uplink needs sign-in, and off
        when online, in Can't Connect (guard.sh handles that), Use Without Satmux, or login mode."""
        now = self.s.now()
        if self.reach().get("state", "ok") in ("blocked", "direct"):
            return self.set_portal("off")
        if self.login_status():
            return self.set_portal("off")
        status = jload(self.s, STATUS, {})
        if status.get("time", 0) > now - 10 and status.get("carriers", 0):
            return self.set_portal("off")
        usb = self.usb_radio()
        up_list = []
        for uid, _, iface in UPLINKS:
            if uid == "wifi2" and not usb:
                continue
            dev, up = self.iface_device(iface)
            if dev and up:
                up_list.append((uid, dev))
        if not up_list:
            return self.set_portal("offline")
        self.clear_offline_dns()
        states = None
        if not fresh:
            cache = jload(self.s, UPLINK_CACHE, {})
            if cache.get("t", 0) > now - 15 and isinstance(cache.get("uplinks"), list):
                states = [u.get("state") for u in cache["uplinks"] if isinstance(u, dict)]
        if states is None:
            plane_st = self._plane_state()
            states = []
            for uid, dev in up_list:
                if probed and uid in probed:
                    states.append(probed[uid])
                    continue
                if uid in STA:
                    ssid = self.opt(f"wireless.{STA[uid][0]}.ssid", "")
                    plane = self.plane_wifi(ssid)
                    if plane and plane.get("kind") == "intranet-only":
                        states.append("intranet")
                        continue
                    if plane and self._in_plane_gap(plane_st, uid, ssid, now):
                        states.append("gap")
                        continue
                states.append(self.captive(dev))
        if any(s in ("online", "standby") for s in states):
            return self.set_portal("off")
        if states and all(s == "gap" for s in states):
            return self.set_portal("off")
        return self.set_portal("on")

    def watch(self):
        """Every minute (cron). Auto-joins known plane Wi-Fi when Wi-Fi uplinks are down, maintains
        plane mode (keepalives, satellite-gap backoff), checks Can't Connect, replays saved
        captive-portal sign-ins on drop and updates the captive-portal redirect."""
        self.auto_join_plane()
        probed = self.plane_maintain()
        res = self._watch(probed)
        self.auto_signin(probed)
        self.sync_portal(fresh=True, probed=probed)
        return res

    # ---- remembered captive-portal sign-ins (record, replay, trace, forget)
    def has_signin(self, ssid):
        return bool(ssid) and self.s.read(signin_path(ssid)) is not None

    def load_signin(self, ssid):
        if not ssid:
            return None
        doc = jload(self.s, signin_path(ssid), None)
        return doc if isinstance(doc, dict) and doc.get("ssid") == ssid and isinstance(doc.get("steps"), list) else None

    def saved_signins(self):
        """Summary list of remembered networks (SSID and timestamp only; never secrets)."""
        out = []
        for fn in self.s.list_dir(SIGNIN_DIR):
            if not fn.endswith(".json"):
                continue
            doc = jload(self.s, f"{SIGNIN_DIR}/{fn}", None)
            if isinstance(doc, dict) and isinstance(doc.get("ssid"), str) and doc["ssid"]:
                out.append({"ssid": doc["ssid"], "saved_at": int(doc.get("saved_at") or 0)})
        out.sort(key=lambda x: x["ssid"].lower())
        return out

    def append_signin_trace(self, entry):
        """Append one redacted trace event (URLs, field NAMES, status codes; never secret/card values)."""
        items = jload(self.s, SIGNIN_TRACE, [])
        if not isinstance(items, list):
            items = []
        clean = dict(entry)
        clean["t"] = int(self.s.now())
        if "url" in clean:
            clean["url"] = redact_url(str(clean["url"]))
        items.append(clean)
        self.s.write(SIGNIN_TRACE, json.dumps(items[-SIGNIN_TRACE_MAX:]), 0o600)

    def signin_trace_json(self):
        raw = self.s.read(SIGNIN_TRACE)
        if not raw:
            return "[]"
        try:
            doc = json.loads(raw)
            return json.dumps(doc, indent=1) if isinstance(doc, list) else "[]"
        except ValueError:
            return "[]"

    def _signin_state_clear(self, ssid):
        st = jload(self.s, SIGNIN_STATE, {})
        if not isinstance(st, dict):
            return
        changed = False
        for k in [k for k in st if k.endswith(":" + ssid)]:
            del st[k]
            changed = True
        if changed:
            self.s.write(SIGNIN_STATE, json.dumps(st), 0o600)

    def _sys_run_bytes(self, args, input=None, timeout=20):
        if type(self.s) is Sys or type(self.s).run_bytes is not Sys.run_bytes:
            return self.s.run_bytes(args, input=input, timeout=timeout)
        rc, out = self.s.run(args, input=input, timeout=timeout)
        return rc, (out or "").encode("utf-8")

    def _signin_curl_get(self, dev, jar, url, ua=""):
        args = ["curl", "-s", "-k", "-L", "--max-redirs", "8", "--proto", "=http,https", "--proto-redir", "=http,https",
                "--interface", dev, "--max-time", "12", "-c", jar, "-b", jar]
        if ua:
            args += ["-A", ua]
        args += ["-w", "\n%{http_code}\n%{url_effective}", url]
        rc, out = self.s.run(args, timeout=15)
        body, code, eff = split_curl_reply(out)
        return rc, body, code, eff or url

    def _signin_curl_post(self, dev, jar, url, content_type, payload, csrf_header="", csrf_val="", method="POST", ua=""):
        ct = "application/json" if content_type == "json" else "application/x-www-form-urlencoded"
        args = ["curl", "-s", "-k", "-L", "--max-redirs", "8", "--proto", "=http,https", "--proto-redir", "=http,https",
                "--interface", dev, "--max-time", "15", "-c", jar, "-b", jar, "-X", method, "-H", f"Content-Type: {ct}"]
        if ua:
            args += ["-A", ua]
        if csrf_header and csrf_val:
            args += ["-H", f"{csrf_header}: {csrf_val}"]
        args += ["--data-binary", "@-", "-w", "\n%{http_code}\n%{url_effective}", url]
        rc, out = self.s.run(args, input=payload, timeout=18)
        body, code, eff = split_curl_reply(out)
        return rc, body, code, eff or url

    def _proxy_curl(self, dev, jar, method, url, req_headers=(), body=None):
        args = ["curl", "-s", "-k", "-i", "--proto", "=http,https", "--interface", dev,
                "--max-time", "15", "--max-filesize", "2097152", "-c", jar, "-b", jar,
                "-X", method, "-H", "Accept-Encoding: identity"]
        for hk, hv in req_headers:
            args += ["-H", f"{hk}: {hv}"]
        if body is not None and method in ("POST", "PUT", "PATCH"):
            args += ["--data-binary", "@-"]
        args.append(url)
        rc, raw = self._sys_run_bytes(args, input=body if method in ("POST", "PUT", "PATCH") else None, timeout=18)
        code, hdrs, resp_body = parse_curl_http_response(raw)
        return rc, code, hdrs, resp_body

    def _portal_proxy_close(self, uplink):
        self.s.remove(proxy_session_path(uplink))
        self.s.remove(f"{TMP}/satmux-signin-jar-{uplink}.txt")

    def _portal_proxy_load(self, uplink):
        sess = jload(self.s, proxy_session_path(uplink), None)
        if not isinstance(sess, dict) or not sess.get("active"):
            return None
        if self.s.now() > float(sess.get("expires_at") or 0):
            self._portal_proxy_close(uplink)
            return None
        return sess

    def _portal_proxy_maybe_save(self, sess):
        """Save the recorded steps once the captive check passes (unless disabled or payment seen)."""
        ssid = sess.get("ssid") or ""
        uplink = sess.get("uplink") or "wifi"
        steps = sess.get("steps") or []
        saved = bool(sess.get("saved"))
        if not saved and sess.get("remember") and not sess.get("payment") and ssid and steps:
            rec = {
                "version": 1, "ssid": ssid, "bssid": sess.get("bssid") or "",
                "saved_at": int(self.s.now()), "entry_url": sess.get("entry_url") or SIGNIN_PROBE_URL,
                "steps": steps,
            }
            rid, _, _ = self.plane_recipe(ssid)
            if rid:
                rec["recipe"] = rid
            self.s.write(signin_path(ssid), json.dumps(rec), 0o600)
            self._signin_state_clear(ssid)
            saved = True
            sess["saved"] = True
        if not sess.get("online"):
            sess["online"] = True
            self.s.write(UPLINK_CACHE, "{}")
            self.sync_portal(fresh=True)
            if ssid:
                self.s.run(["logger", "-t", "satmux", f"signed in to {ssid}"])
            self.append_signin_trace({
                "kind": "record", "ssid": ssid, "uplink": uplink, "steps": len(steps),
                "saved": saved, "payment": bool(sess.get("payment")),
            })
        return saved

    def a_portal_start(self, b):
        """Start a recording reverse-proxy sign-in session for an uplink and return its entry path."""
        uplink = b.get("uplink") or "wifi"
        if uplink not in STA:
            raise ApiError("Unknown connection.")
        sec, iface = STA[uplink]
        dev, up = self.iface_device(iface)
        if not dev or not up:
            raise ApiError("Not connected.")
        ssid = self.opt(f"wireless.{sec}.ssid", "")
        bssid = self.opt(f"wireless.{sec}.bssid", "")
        lan_ip = self.lan_info()["router_ip"]
        self.clear_offline_dns()
        self._portal_proxy_close(uplink)
        jar = f"{TMP}/satmux-signin-jar-{uplink}.txt"
        now = int(self.s.now())
        cap = secrets.token_urlsafe(24)
        sess = {
            "active": True, "uplink": uplink, "cap": cap, "dev": dev, "ssid": ssid, "bssid": bssid,
            "entry_url": SIGNIN_PROBE_URL, "allowed_hosts": [], "allowed_domains": [],
            "remember": True, "payment": False, "saved": False, "online": False,
            "started_at": now, "expires_at": now + PORTAL_PROXY_TTL,
            "jar": jar, "last_page_url": "", "last_hidden": {}, "steps": [],
        }
        cur_url = SIGNIN_PROBE_URL
        entry_url = ""
        _, _, hint_host = self.plane_recipe(ssid)
        hint_url = f"http://{hint_host}/" if hint_host and not is_private_host(hint_host, lan_ip) else ""
        tried_hint = False
        for _ in range(6):
            rc, code, hdrs, rbody = self._proxy_curl(dev, jar, "GET", cur_url)
            if rc != 0 or code == 0:
                if hint_url and not tried_hint and cur_url == SIGNIN_PROBE_URL:
                    tried_hint = True
                    cur_url = hint_url
                    continue
                self._portal_proxy_close(uplink)
                self.append_signin_trace({"kind": "probe", "ssid": ssid, "uplink": uplink, "method": "GET",
                                          "url": cur_url, "status": 0, "result": "unreachable"})
                return {"online": False, "ssid": ssid, "error": "Can't reach sign-in page."}
            text = rbody.decode("utf-8", "replace")
            if code == 200 and "Success" in text and url_host(cur_url) == "captive.apple.com":
                self._portal_proxy_close(uplink)
                self.s.write(UPLINK_CACHE, "{}")
                self.sync_portal(fresh=True)
                return {"online": True, "ssid": ssid}
            loc = next((v for k, _, v in hdrs if k == "location"), "")
            if 300 <= code < 400 and loc:
                resolved = resolve_url(cur_url, loc)
                parts = parse_url_parts(resolved)
                if not parts or is_private_host(parts[1], lan_ip):
                    self._portal_proxy_close(uplink)
                    self.append_signin_trace({"kind": "probe", "ssid": ssid, "uplink": uplink, "method": "GET",
                                              "url": resolved, "status": code, "result": "refused"})
                    return {"online": False, "ssid": ssid, "error": "Can't sign in here. Use Open in Browser."}
                add_allowed_host(sess, parts[1], lan_ip)
                if parts[1] not in CAPTIVE_CHECK_HOSTS:
                    entry_url = resolved
                    break
                cur_url = resolved
                continue
            # Non-redirect portal page (e.g. inline HTTP captive page or meta refresh)
            mref = META_REFRESH_RE.search(text)
            if mref:
                resolved = resolve_url(cur_url, html_unescape(mref.group(2)))
                parts = parse_url_parts(resolved)
                if not parts or is_private_host(parts[1], lan_ip):
                    self._portal_proxy_close(uplink)
                    self.append_signin_trace({"kind": "probe", "ssid": ssid, "uplink": uplink, "method": "GET",
                                              "url": resolved, "status": code, "result": "refused"})
                    return {"online": False, "ssid": ssid, "error": "Can't sign in here. Use Open in Browser."}
                add_allowed_host(sess, parts[1], lan_ip)
                entry_url = resolved
                break
            chost = url_host(cur_url)
            if is_private_host(chost, lan_ip):
                self._portal_proxy_close(uplink)
                return {"online": False, "ssid": ssid, "error": "Can't sign in here. Use Open in Browser."}
            add_allowed_host(sess, chost, lan_ip)
            meta = scan_page_meta(text, cur_url)
            for act in meta.get("form_actions") or []:
                ap = parse_url_parts(act)
                if ap and not is_private_host(ap[1], lan_ip):
                    add_allowed_host(sess, ap[1], lan_ip)
            entry_url = cur_url
            break
        if not entry_url:
            self._portal_proxy_close(uplink)
            return {"online": False, "ssid": ssid, "error": "Can't reach sign-in page."}
        sess["entry_url"] = entry_url
        self.s.write(proxy_session_path(uplink), json.dumps(sess), 0o600)
        self.append_signin_trace({"kind": "probe", "ssid": ssid, "uplink": uplink, "method": "GET",
                                  "url": entry_url, "status": 200, "result": "proxy"})
        return {
            "online": False, "ssid": ssid,
            "url": PORTAL_ORIGIN + proxy_url_for(entry_url, entry_url, uplink, cap, sess["allowed_hosts"], sess["allowed_domains"], lan_ip),
        }

    def portal_proxy_request(self, uplink, cap, rest, query, method, env, body):
        """Serve one request through /satmux/portal/<uplink>/<cap>/... while that uplink is in sign-in."""
        if uplink not in STA:
            raise ApiError("Not found.", 404)
        sess = self._portal_proxy_load(uplink)
        if not sess:
            raise ApiError("Not in sign-in.", 403)
        expected_cap = str(sess.get("cap") or "")
        if not expected_cap or not cap or not hmac.compare_digest(cap, expected_cap):
            raise ApiError("Not in sign-in.", 403)
        sec, iface = STA[uplink]
        dev, up = self.iface_device(iface)
        if not dev or not up:
            self._portal_proxy_close(uplink)
            raise ApiError("Not connected.", 403)
        lan_ip = self.lan_info()["router_ip"]
        json_hdrs = {"Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}

        # Control endpoints from the thin top bar (capability-authorized, scoped to this uplink only)
        if rest == "_bar/remember":
            if method != "POST":
                raise ApiError("Method not allowed.", 405)
            data = json.loads(body or "{}")
            if not isinstance(data, dict):
                raise ValueError("object expected")
            sess["remember"] = bool(data.get("remember"))
            sess["expires_at"] = int(self.s.now()) + PORTAL_PROXY_TTL
            self.s.write(proxy_session_path(uplink), json.dumps(sess), 0o600)
            return 200, json_hdrs, json.dumps({"ok": True, "remember": sess["remember"]}).encode("utf-8")
        if rest == "_bar/done":
            if method != "POST":
                raise ApiError("Method not allowed.", 405)
            online = bool(sess.get("online"))
            if not online and self.captive(dev) == "online":
                online = True
                self._portal_proxy_maybe_save(sess)
            saved = bool(sess.get("saved"))
            self._portal_proxy_close(uplink)
            self.s.write(UPLINK_CACHE, "{}")
            self.sync_portal(fresh=True)
            return 200, json_hdrs, json.dumps({"ok": True, "online": online, "remembered": saved}).encode("utf-8")
        if rest == "_bar" or rest.startswith("_bar/"):
            raise ApiError("Not found.", 404)

        # Entry redirect: /satmux/portal/<uplink>/<cap>/ -> proxied entry URL
        if not rest and method == "GET":
            entry = sess.get("entry_url") or SIGNIN_PROBE_URL
            loc = proxy_url_for(entry, entry, uplink, cap, sess.get("allowed_hosts"), sess.get("allowed_domains"), lan_ip)
            return 302, {"Location": loc, "Cache-Control": "no-store"}, b""

        if method not in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"):
            raise ApiError("Method not allowed.", 405)

        decoded = decode_proxy_target(rest, query)
        if not decoded:
            raise ApiError("Host not allowed.", 403)
        scheme, host, hostport, target_url = decoded
        if is_private_host(host, lan_ip) or not host_allowed(host, sess.get("allowed_hosts"), sess.get("allowed_domains"), lan_ip):
            raise ApiError("Host not allowed.", 403)

        # Inspect request payload (before forwarding) for recording & payment refusal
        req_ct = env.get("CONTENT_TYPE") or env.get("HTTP_CONTENT_TYPE") or ""
        ctype = "json" if "json" in req_ct.lower() else "form"
        submitted = {}
        is_mutating = method in ("POST", "PUT", "PATCH")
        if is_mutating:
            if is_payment_host(target_url):
                sess["payment"] = True
                sess["steps"] = []
            if ctype == "json":
                try:
                    jdoc = json.loads(body or "{}")
                    if isinstance(jdoc, dict):
                        submitted = jdoc
                except ValueError:
                    submitted = {}
            elif not req_ct or "application/x-www-form-urlencoded" in req_ct.lower():
                for k, v in urllib.parse.parse_qsl(body or "", keep_blank_values=True):
                    submitted[k] = v
            if any(is_card_field(str(k)) for k in submitted):
                sess["payment"] = True
                sess["steps"] = []

        # Build safe upstream request headers (never forward cookies, capability, or router tokens)
        up_hdrs = []
        if req_ct and is_mutating:
            up_hdrs.append(("Content-Type", req_ct))
        if env.get("HTTP_ACCEPT"):
            up_hdrs.append(("Accept", env["HTTP_ACCEPT"]))
        csrf_hdr = ""
        for env_k, hdr_name in (("HTTP_X_CSRF_TOKEN", "X-CSRF-Token"), ("HTTP_X_XSRF_TOKEN", "X-XSRF-Token")):
            if env.get(env_k):
                up_hdrs.append((hdr_name, env[env_k]))
                if not csrf_hdr:
                    csrf_hdr = hdr_name
        if env.get("HTTP_X_REQUESTED_WITH"):
            up_hdrs.append(("X-Requested-With", env["HTTP_X_REQUESTED_WITH"]))
        if is_mutating:
            up_hdrs.append(("Origin", f"{scheme}://{hostport}"))
        ref = env.get("HTTP_REFERER") or ""
        ref_prefix = f"{PORTAL_PROXY_PREFIX}/{uplink}/{cap}/"
        ref_idx = ref.find(ref_prefix)
        if ref_idx >= 0:
            ref_tail = ref[ref_idx + len(ref_prefix):]
            ref_p, _, ref_q = ref_tail.partition("?")
            ref_dec = decode_proxy_target(ref_p, ref_q)
            if ref_dec:
                up_hdrs.append(("Referer", ref_dec[3]))
        elif is_mutating and sess.get("last_page_url"):
            up_hdrs.append(("Referer", sess["last_page_url"]))

        jar = sess.get("jar") or f"{TMP}/satmux-signin-jar-{uplink}.txt"
        rc, code, resp_hdrs, resp_bytes = self._proxy_curl(dev, jar, method, target_url, up_hdrs, body if is_mutating else None)
        if rc != 0 or code == 0:
            err_html = (
                "<!doctype html><meta name=viewport content='width=device-width'>"
                + PROXY_BAR_CSS
                + proxy_inject_script(target_url, uplink, cap, sess.get("allowed_hosts"), sess.get("allowed_domains"))
                + proxy_bar_html(sess.get("remember", True))
                + "<div style='max-width:420px;margin:48px auto;padding:0 20px;"
                "font-family:-apple-system,system-ui,sans-serif;text-align:center'>"
                "<h2>Can’t Reach Sign-In Page</h2>"
                f"<p><a href='{ROUTER_ORIGIN}/satmux/' style='color:#0a66d6;text-decoration:none;font-size:17px'>"
                "Back to Satmux Router</a></p></div>"
            )
            return 502, {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store"}, err_html.encode("utf-8")

        resp_ct = next((v for k, _, v in resp_hdrs if k == "content-type"), "text/html; charset=utf-8")
        ct_low = resp_ct.lower()
        is_html = "text/html" in ct_low or "application/xhtml" in ct_low
        is_json = "application/json" in ct_low or "+json" in ct_low
        is_css = "text/css" in ct_low
        is_text = is_html or is_json or is_css or ct_low.startswith("text/") or "javascript" in ct_low or "xml" in ct_low or "svg" in ct_low
        resp_text = resp_bytes.decode("utf-8", "replace") if is_text else ""
        if is_text and ROUTER_HOST in resp_text.lower():
            raise ApiError("Host not allowed.", 403)

        # Scan HTML/JSON response for payment refusal & fresh hidden/CSRF tokens
        meta = scan_page_meta(resp_text, target_url) if (is_html or is_json) else None
        if meta and meta["payment"]:
            sess["payment"] = True
            sess["steps"] = []

        # Record mutating requests while Remember Sign-In is on and no payment seen
        ssid = sess.get("ssid") or self.opt(f"wireless.{sec}.ssid", "")
        if is_mutating:
            if sess.get("remember") and not sess.get("payment"):
                last_hidden = sess.get("last_hidden") if isinstance(sess.get("last_hidden"), dict) else {}
                last_vals = {str(v) for v in last_hidden.values() if v}
                user_fields = {}
                hidden_names = []
                for k, v in submitted.items():
                    ks = str(k)
                    is_tok = (ks in last_hidden) or (isinstance(v, str) and v in last_vals) or is_token_name(ks)
                    if is_tok:
                        hidden_names.append(ks)
                    else:
                        user_fields[ks] = v
                secret_names = sorted(k for k in user_fields if is_secret_field(k))
                step_rec = {
                    "method": method, "url": target_url,
                    "refresh_url": sess.get("last_page_url") or sess.get("entry_url") or SIGNIN_PROBE_URL,
                    "content_type": ctype, "csrf_header": csrf_hdr,
                    "fields": user_fields, "hidden_names": sorted(set(hidden_names)),
                    "secret_names": secret_names,
                }
                steps = list(sess.get("steps") or [])
                same_last = (
                    bool(steps) and steps[-1].get("url") == target_url
                    and sorted((steps[-1].get("fields") or {}).keys()) == sorted(user_fields.keys())
                )
                if same_last:
                    steps[-1] = step_rec
                else:
                    steps.append(step_rec)
                sess["steps"] = steps
            trace_entry = {
                "kind": "proxy", "ssid": ssid, "uplink": uplink, "method": method,
                "url": target_url, "status": code, "content_type": ctype,
            }
            if sess.get("payment"):
                trace_entry.update(payment=True, result="refused")
            else:
                trace_entry["fields"] = sorted(str(k) for k in submitted)
            self.append_signin_trace(trace_entry)

        # Track page URL and hidden/CSRF tokens for the next step (multi-step flows / SPAs)
        if meta:
            next_hidden = dict(meta.get("hidden") or {})
            if meta.get("meta_csrf"):
                next_hidden.setdefault(meta.get("meta_csrf_name") or "csrf_token", meta["meta_csrf"])
            if is_html or next_hidden:
                sess["last_page_url"] = target_url
                sess["last_hidden"] = next_hidden
            for act in meta.get("form_actions") or []:
                ap = parse_url_parts(act)
                if ap and host_allowed(ap[1], sess.get("allowed_hosts"), sess.get("allowed_domains"), lan_ip):
                    add_allowed_host(sess, ap[1], lan_ip)

        # Check captive portal pass after mutating requests (or GET with query)
        checked_online = False
        if (is_mutating or (method == "GET" and query and (is_html or 300 <= code < 400))) and 200 <= code < 400:
            if self.captive(dev) == "online":
                checked_online = True
                if method == "GET" and query and not sess.get("steps") and sess.get("remember") and not sess.get("payment"):
                    qfields = dict(urllib.parse.parse_qsl(query, keep_blank_values=True))
                    if not any(is_card_field(k) for k in qfields):
                        sess["steps"] = [{
                            "method": "GET", "url": target_url.partition("?")[0],
                            "refresh_url": sess.get("entry_url") or SIGNIN_PROBE_URL,
                            "content_type": "form", "csrf_header": "",
                            "fields": qfields, "hidden_names": [],
                            "secret_names": sorted(k for k in qfields if is_secret_field(k)),
                        }]
                self._portal_proxy_maybe_save(sess)

        # Build safe response headers (strip cookies, CSP, HSTS, X-Frame-Options)
        out_hdrs = {"Cache-Control": "no-store"}
        if resp_ct:
            out_hdrs["Content-Type"] = resp_ct
        for lk, _, hv in resp_hdrs:
            if lk in STRIP_RESP_HEADERS or lk == "content-type":
                continue
            if lk == "location":
                resolved = resolve_url(target_url, hv)
                parts = parse_url_parts(resolved)
                if not parts or is_private_host(parts[1], lan_ip):
                    raise ApiError("Host not allowed.", 403)
                if parts[1] in CAPTIVE_CHECK_HOSTS:
                    if not checked_online and self.captive(dev) == "online":
                        self._portal_proxy_maybe_save(sess)
                    out_hdrs["Location"] = f"{ROUTER_ORIGIN}/satmux/" if sess.get("online") else proxy_url_for(
                        sess.get("entry_url") or SIGNIN_PROBE_URL, target_url, uplink, cap,
                        sess.get("allowed_hosts"), sess.get("allowed_domains"), lan_ip,
                    )
                else:
                    add_allowed_host(sess, parts[1], lan_ip)
                    out_hdrs["Location"] = proxy_url_for(
                        resolved, target_url, uplink, cap, sess.get("allowed_hosts"), sess.get("allowed_domains"), lan_ip,
                    )
            elif lk == "refresh":
                mref = re.match(r"^(\s*\d+\s*;\s*url=)(.+)$", hv, re.I)
                if mref:
                    raw_ref = mref.group(2).strip().strip("'\"")
                    resolved = resolve_url(target_url, raw_ref)
                    parts = parse_url_parts(resolved)
                    if not parts or is_private_host(parts[1], lan_ip):
                        raise ApiError("Host not allowed.", 403)
                    out_hdrs["Refresh"] = mref.group(1) + proxy_url_for(
                        raw_ref, target_url, uplink, cap, sess.get("allowed_hosts"), sess.get("allowed_domains"), lan_ip,
                    )

        # Refresh session TTL (at most 15 minutes after the last request) and persist
        now = int(self.s.now())
        sess["expires_at"] = now + PORTAL_PROXY_TTL
        self.s.write(proxy_session_path(uplink), json.dumps(sess), 0o600)

        if is_html:
            rewritten = rewrite_html(resp_text, target_url, uplink, cap, sess, lan_ip)
            return code, out_hdrs, rewritten.encode("utf-8")
        if is_css:
            rewritten = rewrite_css(resp_text, target_url, uplink, cap, sess, lan_ip)
            return code, out_hdrs, rewritten.encode("utf-8")
        return code, out_hdrs, resp_bytes

    def a_forget_signin(self, b):
        """Remove a remembered captive-portal sign-in for one SSID."""
        ssid = b.get("ssid")
        check_ssid(ssid)
        self.s.remove(signin_path(ssid))
        self._signin_state_clear(ssid)

    def replay_signin(self, uid, dev, rec):
        """Replay a saved sign-in over `dev` with a fresh cookie jar and live hidden/CSRF token refresh.
        Picks the airline recipe and portal hint from plane-wifi.json when present."""
        ssid = rec.get("ssid") or ""
        steps = rec.get("steps") or []
        if not steps:
            return False
        for st in steps:
            if is_payment_host(st.get("url", "")) or any(is_card_field(k) for k in (st.get("fields") or {})):
                return False
        rid, rcfg, hint_host = self.plane_recipe(ssid, rec.get("recipe") or "")
        hint_url = f"http://{hint_host}/" if hint_host else ""
        trim_fields = bool(rcfg.get("trim"))
        prefer_hint = bool(rcfg.get("prefer_hint")) and bool(hint_url)
        ua = PLANE_DESKTOP_UA if rcfg.get("desktop_ua") else ""
        jar = f"{TMP}/satmux-signin-replay-{uid}.txt"
        self.s.remove(jar)
        try:
            last_body, last_url = "", ""
            for idx, st in enumerate(steps):
                ref_url = st.get("refresh_url") or rec.get("entry_url") or SIGNIN_PROBE_URL
                if prefer_hint and ref_url == SIGNIN_PROBE_URL:
                    ref_url = hint_url
                need_get = idx == 0 or (ref_url and ref_url != last_url and not last_body)
                if need_get:
                    rc, gbody, gcode, geff = self._signin_curl_get(dev, jar, ref_url, ua=ua)
                    if (rc != 0 or gcode in ("", "000")) and hint_url and ref_url != hint_url:
                        rc, gbody, gcode, geff = self._signin_curl_get(dev, jar, hint_url, ua=ua)
                    if (rc != 0 or gcode in ("", "000")) and ref_url != SIGNIN_PROBE_URL:
                        rc, gbody, gcode, geff = self._signin_curl_get(dev, jar, SIGNIN_PROBE_URL, ua=ua)
                    if rc != 0 or gcode in ("", "000"):
                        tr = {"kind": "replay", "ssid": ssid, "uplink": uid, "step": idx + 1,
                              "method": "GET", "url": ref_url, "status": 0, "result": "unreachable"}
                        if rid:
                            tr["recipe"] = rid
                        self.append_signin_trace(tr)
                        return False
                    last_body, last_url = gbody, geff
                extracted = extract_live_tokens(last_body, last_url, st)
                if extracted is None:
                    tr = {"kind": "replay", "ssid": ssid, "uplink": uid, "step": idx + 1,
                          "method": "GET", "url": last_url, "status": 0, "payment": True,
                          "result": "refused"}
                    if rid:
                        tr["recipe"] = rid
                    self.append_signin_trace(tr)
                    return False
                fresh_hidden, live_url, meta_csrf = extracted
                method = (st.get("method") or "POST").upper()
                ctype = st.get("content_type") or "form"
                hidden_names = set(st.get("hidden_names") or [])
                payload_map = dict(st.get("fields") or {})
                if trim_fields:
                    for k, v in list(payload_map.items()):
                        if isinstance(v, str) and not is_secret_field(k):
                            payload_map[k] = v.strip()
                if ctype == "json":
                    for k, v in fresh_hidden.items():
                        if k in hidden_names:
                            payload_map[k] = v
                else:
                    for k, v in fresh_hidden.items():
                        payload_map[k] = v
                csrf_hdr = st.get("csrf_header") or ""
                csrf_val = meta_csrf or next((v for k, v in fresh_hidden.items() if is_token_name(k) and v), "")
                if not csrf_val and fresh_hidden:
                    csrf_val = next(iter(fresh_hidden.values()))
                target = live_url or st.get("url") or SIGNIN_PROBE_URL
                if method == "GET":
                    q = urlencode_pairs(list(payload_map.items()))
                    full = target + (("&" if "?" in target else "?") + q if q else "")
                    rc, rbody, rcode, reff = self._signin_curl_get(dev, jar, full, ua=ua)
                else:
                    body_str = json.dumps(payload_map) if ctype == "json" else urlencode_pairs(list(payload_map.items()))
                    rc, rbody, rcode, reff = self._signin_curl_post(dev, jar, target, ctype, body_str, csrf_hdr, csrf_val, method, ua=ua)
                status_int = int(rcode) if rcode.isdigit() else 0
                tr = {"kind": "replay", "ssid": ssid, "uplink": uid, "step": idx + 1,
                      "method": method, "url": target, "status": status_int,
                      "content_type": ctype, "fields": sorted(payload_map.keys())}
                if rid:
                    tr["recipe"] = rid
                self.append_signin_trace(tr)
                if rc != 0 or rcode in ("", "000"):
                    return False
                last_body, last_url = rbody, reff
            ok = self.captive(dev) == "online"
            tr = {"kind": "replay_result", "ssid": ssid, "uplink": uid,
                  "result": "online" if ok else "failed"}
            if rid:
                tr["recipe"] = rid
            self.append_signin_trace(tr)
            return ok
        finally:
            self.s.remove(jar)

    def auto_signin(self, probed=None):
        """During watch(): if a Wi-Fi uplink hits a captive portal and has a saved sign-in,
        replay it (up to 2 tries); on failure, stop retrying so sync_portal falls back to the pop-up.
        Never runs on intranet-only planes or during satellite-gap backoff."""
        if not self.s.list_dir(SIGNIN_DIR):
            return
        if self.reach().get("state", "ok") in ("blocked", "direct") or self.login_status():
            return
        usb = self.usb_radio()
        st_map = jload(self.s, SIGNIN_STATE, {})
        if not isinstance(st_map, dict):
            st_map = {}
        plane_st = self._plane_state()
        now = self.s.now()
        dirty = False
        for uid, (sec, iface) in STA.items():
            if uid == "wifi2" and not usb:
                continue
            ssid = self.opt(f"wireless.{sec}.ssid", "")
            plane = self.plane_wifi(ssid)
            if plane and plane.get("kind") == "intranet-only":
                continue
            rec = self.load_signin(ssid)
            if not rec:
                continue
            dev, up = self.iface_device(iface)
            if not dev or not up:
                continue
            if probed and uid in probed:
                cap = probed[uid]
            elif plane and self._in_plane_gap(plane_st, uid, ssid, now):
                continue
            else:
                self.clear_offline_dns()
                cap = self.captive(dev)
            key = f"{uid}:{ssid}"
            if cap == "online":
                if st_map.get(key, {}).get("fails"):
                    st_map[key] = {"fails": 0, "t": int(self.s.now())}
                    dirty = True
                continue
            if cap != "portal":
                continue
            cur = st_map.get(key) if isinstance(st_map.get(key), dict) else {}
            fails = int(cur.get("fails") or 0)
            if fails >= SIGNIN_REPLAY_TRIES:
                continue
            ok = False
            while fails < SIGNIN_REPLAY_TRIES:
                if self.replay_signin(uid, dev, rec):
                    ok = True
                    break
                fails += 1
            if ok:
                st_map[key] = {"fails": 0, "t": int(self.s.now())}
                dirty = True
                self.s.write(UPLINK_CACHE, "{}")
                self.s.run(["logger", "-t", "satmux", f"signed in to {ssid}"])
            else:
                st_map[key] = {"fails": fails, "t": int(self.s.now())}
                dirty = True
        if dirty:
            self.s.write(SIGNIN_STATE, json.dumps(st_map), 0o600)

    def _watch(self, probed=None):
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
        up = None
        if self.plane_wifi_entries():
            # Known plane uplink in satellite gap or intranet-only: never trigger Can't Connect.
            up = self.active_uplink()
            if up and up[0] in STA:
                up_uid = up[0]
                up_ssid = self.opt(f"wireless.{STA[up_uid][0]}.ssid", "")
                plane = self.plane_wifi(up_ssid)
                if plane:
                    if plane.get("kind") == "intranet-only":
                        return "ok"
                    if (probed and probed.get(up_uid) == "gap") or self._in_plane_gap(self._plane_state(), up_uid, up_ssid, now):
                        if "zero_since" in reach:
                            self.set_reach({"state": "ok"})
                        return "ok"
        if "zero_since" not in reach:
            self.set_reach({"state": "ok", "zero_since": now})
            return "ok"
        if now - reach["zero_since"] < 50:
            return "ok"
        if up is None:
            up = self.active_uplink()
        if not up:
            return "ok"
        cap = probed[up[0]] if (probed and up[0] in probed) else self.captive(up[2])
        if cap != "online" or self.relay_reachable(up[2]):
            return "ok"
        self.set_reach({"state": "blocked", "since": now, "uplink": up[3]})
        self.set_portal("off")
        self.s.spawn([GUARD, "block"])
        return "blocked"

    def sample_run(self):
        """Per-minute cron run: latency, saved round trips and Can't Connect. While blocked, keep
        checking every 5 s for ~50 s so recovery clears within seconds; a lock stops overlapping runs."""
        if not self.s.try_lock(SAMPLE_LOCK):
            return None
        try:
            start = self.s.now()
            self.sample()
            state = self.watch()
            slept = 0
            while state == "blocked" and slept < WATCH_WINDOW and 0 <= self.s.now() - start < WATCH_WINDOW:
                self.s.sleep(WATCH_INTERVAL)
                slept += WATCH_INTERVAL
                state = self.watch()
            return state
        finally:
            self.s.unlock(SAMPLE_LOCK)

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
        drv = self.usb_driver_check()
        uplinks = self._uplinks(False, drv)
        _, daily = self.sample()
        speed = jload(self.s, SPEED_RUN, {})
        running = bool(speed.get("running")) and speed.get("t", 0) > self.s.now() - 120
        login_doc = None
        if login:
            uid = login.get("uplink") or next((u["id"] for u in uplinks if u["state"] == "login"), None)
            if not uid:
                for u_id, _, iface in UPLINKS:
                    if u_id == "wifi2" and not self.usb_radio():
                        continue
                    dev, _ = self.iface_device(iface)
                    if dev and dev == login["dev"]:
                        uid = u_id
                        break
            login_doc = {"uplink": uid or "wifi", "seconds": login["seconds"]}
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
            "login": login_doc,
            "uplinks": uplinks,
            "usb_driver": {"supported": drv["supported"], "installed": drv["installed"], "busy": self.usb_driver_busy()},
            "networks": {"home": {"ssid": w["home"] or f"satmux-{suf}", "enabled": True, "hidden": w["home_hidden"]},
                         # the second network: only with a home connection; named after the main one and
                         # its exit until given a name of its own
                         "shared": {"ssid": self.shared_ssid(), "available": self.has_home(),
                                    "enabled": w["shared_enabled"] and self.has_home(), "exit": self.shared_exit(),
                                    "custom_name": self.opt("satmux.shared.custom_name") == "1",
                                    "hidden": w["shared_hidden"]}},
            "name_presets": self.name_presets(),
            "exits": self.exits(),
            "devices": self.devices(),
            "lan": self.lan_info(),
            "settings": {"use_phone": self.flag("satmux.main.use_phone"), "join_known": self.flag("satmux.main.join_known"),
                         "join_plane": self.flag("satmux.main.join_plane"),
                         "wifi_range": self.wifi_range(),
                         "auto_update": self.flag("satmux.main.auto_update"), "vpn": self.flag("satmux.main.vpn"),
                         "version": (self.s.read("/usr/share/satmux/VERSION") or "").strip() or "0.0.0",
                         "update_checked": None, "update_available": None},
            "known_networks": self.known_networks(),
            "saved_signins": self.saved_signins(),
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
            plane = self.plane_wifi(ssid)
            if plane:
                n["airline"] = plane.get("airline", "")
                n["plane_kind"] = plane.get("kind", "internet")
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
        uid = b.get("uplink")
        iface = dict((u, i) for u, _, i in UPLINKS).get(uid)
        if not iface:
            raise ApiError("Unknown connection.")
        if uid in STA:
            self._portal_proxy_close(uid)
        rc, out = self.s.run(["/usr/libexec/satmux/login.sh", iface, "5"])
        if rc != 0:
            raise ApiError(out.strip() or "Can't start login.")
        self.s.write(UPLINK_CACHE, "{}")
        self.set_portal("off")

    def a_login_stop(self, b):
        for uid in STA:
            self._portal_proxy_close(uid)
        self.s.run(["/usr/libexec/satmux/login.sh", "--stop"])
        self.s.write(UPLINK_CACHE, "{}")
        self.sync_portal(fresh=True)

    def a_settings(self, b):
        if "wifi_range" in b and b["wifi_range"] not in ("normal", "short"):
            raise ApiError("Unknown Wi-Fi range.")
        for k in ("use_phone", "join_known", "join_plane", "auto_update", "vpn"):
            if k in b:
                self.s.uci("set", f"satmux.main.{k}={'1' if b[k] else '0'}")
        if "wifi_range" in b:
            self.s.uci("set", f"satmux.main.wifi_range={b['wifi_range']}")
        self.commit("satmux")
        if "wifi_range" in b:
            self.place_aps(self.sta_radio())
            self.commit("wireless")
            self.s.spawn([WIFI_RELOAD])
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
        """The main network's name, password or hidden flag, or the second network's. The second
        network's name follows the main one and its exit until it is given a name of its own; typing
        the followed name again makes it follow."""
        net = b.get("net")
        if net not in ("home", "shared"):
            raise ApiError("Unknown network.")
        has_hidden = "hidden" in b and b["hidden"] is not None
        named = b.get("ssid") is not None if has_hidden else (net == "home" or b.get("ssid") is not None)
        if named:
            check_ssid(b.get("ssid"))
        if net == "home" and named and len(b["ssid"].strip().encode()) > 27:   # room for "-home"
            raise ApiError("Name too long.")
        check_pass(b.get("pass"), required=not named and not has_hidden)
        w = self.s.uci_show("wireless")
        ssid = b["ssid"].strip() if named else None
        follow = net == "home" and named and self.opt("satmux.shared.custom_name") != "1"
        shared_ssid = self.follow_ssid(base=ssid) if follow else ssid if net == "shared" else None
        for r in self.radios():
            if net == "home" and ssid is not None:
                self.s.uci("set", f"wireless.satmux_home_{r}.ssid={ssid}")
            if shared_ssid and f"wireless.satmux_shared_{r}" in w:
                self.s.uci("set", f"wireless.satmux_shared_{r}.ssid={shared_ssid}")
            if b.get("pass"):
                self.s.uci("set", f"wireless.satmux_{net}_{r}.key={b['pass']}")
            if has_hidden and f"wireless.satmux_{net}_{r}" in w:
                self.s.uci("set", f"wireless.satmux_{net}_{r}.hidden={'1' if b['hidden'] else '0'}")
        if net == "shared":
            if named:
                self.s.uci("set", f"satmux.shared.custom_name={'0' if ssid == self.follow_ssid() else '1'}")
            if b.get("pass"):
                self.s.uci("set", "satmux.shared.keyed=1")
            if named or b.get("pass"):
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
        self.set_portal("off")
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
        self.set_portal("off")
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
            self._plane_state_clear(ssid=ssid)
            self.place_aps(self.sta_radio())
            self.commit("wireless")
            self.s.spawn([WIFI_RELOAD])
            self.s.write(UPLINK_CACHE, "{}")
            self.sync_portal(fresh=True)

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
        self.s.uci("del_list", f"dhcp.@dnsmasq[0].address=/portal.satmux.router/{old_ip}")
        self.s.uci("add_list", f"dhcp.@dnsmasq[0].address=/portal.satmux.router/{rip}")
        self.commit("network", "dhcp")
        self.s.spawn(["sh", "-c", "sleep 2; /etc/init.d/network reload; /etc/init.d/dnsmasq restart"])

    def a_password(self, b):
        self.set_password(b.get("password"))

    def a_restart(self, b):
        self.s.spawn(["sh", "-c", "sleep 2; reboot"])

    def a_erase(self, b):
        for fn in self.s.list_dir(SIGNIN_DIR):
            self.s.remove(f"{SIGNIN_DIR}/{fn}")
        self.s.remove(SIGNIN_TRACE)
        self.s.remove(SIGNIN_STATE)
        self.s.remove(PLANE_STATE)
        for uid in STA:
            self._portal_proxy_close(uid)
            self.s.remove(f"{TMP}/satmux-signin-replay-{uid}.txt")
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
        self._join_uplink_cfg(uplink, ssid, pw, radio, save_known=True)
        self.sync_portal(fresh=True)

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
                     ("firewall.satmux_shared_portal", "rule"), ("firewall.satmux_shared_portal.name", "satmux shared portal"),
                     ("firewall.satmux_shared_portal.src", "shared"), ("firewall.satmux_shared_portal.proto", "tcp"),
                     ("firewall.satmux_shared_portal.dest_port", "8089"), ("firewall.satmux_shared_portal.target", "ACCEPT"),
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

    def a_install_usb_driver(self, b):
        if self.usb_driver_busy():
            return {"ok": True}
        drv = self.usb_driver_check()
        if not drv["supported"]:
            raise ApiError(drv["reason"] or "Not supported.")
        if drv["reason"]:
            raise ApiError(drv["reason"])
        self.s.write(USB_DRIVER_RUN, json.dumps({"busy": True, "action": "install", "t": self.s.now()}))
        self.s.spawn([USB_DRIVER, "install"])

    def a_remove_usb_driver(self, b):
        if self.usb_driver_busy():
            return {"ok": True}
        drv = self.usb_driver_check()
        if not drv["supported"]:
            raise ApiError(drv["reason"] or "Not supported.")
        if not drv["installed"]:
            raise ApiError("Not installed.")
        self.s.write(USB_DRIVER_RUN, json.dumps({"busy": True, "action": "remove", "t": self.s.now()}))
        self.s.spawn([USB_DRIVER, "remove"])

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


def request_host(env):
    """Normalize HTTP_HOST to a lowercased hostname without port or trailing dot."""
    raw = (env.get("HTTP_HOST") or "").strip().lower()
    if not raw or any(ord(c) <= 32 or ord(c) == 127 or c in "/\\@," for c in raw):
        return ""
    if raw.startswith("["):
        end = raw.find("]")
        if end < 0:
            return ""
        after = raw[end + 1:]
        if after and (not after.startswith(":") or not after[1:].isdigit()):
            return ""
        return raw[1:end].rstrip(".")
    if ":" in raw:
        host, _, port = raw.rpartition(":")
        if not port.isdigit():
            return ""
    else:
        host = raw
    return host.rstrip(".")


def handle_bytes(env, body, router=None):
    """One request -> (status, headers, body_bytes). Supports binary portal proxy responses."""
    r = router or Router()
    path = env.get("PATH_INFO", "").strip("/")
    method = env.get("REQUEST_METHOD", "GET")
    remote = env.get("REMOTE_ADDR", "")
    session = cookie(env, "satmux_session")
    req_host = request_host(env)
    headers = {"Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
    try:
        # Recording reverse proxy for airline captive portals: /satmux/portal/<uplink>/<cap>/...
        # Served ONLY on the separate portal origin (portal.satmux.router), authorized by capability.
        if path == "satmux/portal" or path.startswith("satmux/portal/"):
            if req_host != PORTAL_HOST:
                raise ApiError("Not found.", 404)
            if r.client_network(remote) != "home":
                raise ApiError("Not available on this network.", 403)
            tail = path[len("satmux/portal/"):] if path.startswith("satmux/portal/") else ""
            uplink, _, after_u = tail.partition("/")
            cap, _, rest = after_u.partition("/")
            query = env.get("QUERY_STRING", "")
            return r.portal_proxy_request(uplink, cap, rest, query, method, env, body)
        # Never serve router API or router-page endpoints on the portal origin.
        if req_host == PORTAL_HOST or req_host.endswith("." + PORTAL_HOST):
            raise ApiError("Not found.", 404)
        if method == "POST" and path == "signin":
            if r.client_network(remote) == "shared":
                raise ApiError("Not available on this network.", 403)
            data = json.loads(body or "{}")
            time.sleep(0.5)
            if not r.password_ok(data.get("password", "")):
                raise ApiError("Wrong password.", 403)
            tok = r.new_session()
            headers["Set-Cookie"] = f"satmux_session={tok}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_S}"
            return 200, headers, json.dumps({"ok": True}).encode("utf-8")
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
                return 200, headers, json.dumps(doc).encode("utf-8")
            if not (blocked and method == "POST" and path in ("try_again", "use_direct", "use_vpn")
                    and hmac.compare_digest(str(token or ""), r.csrf(None))):
                raise
        if method == "GET" and path == "state":
            doc = r.state()
            doc["token"] = r.csrf(session if session in r.sessions() else None)
            return 200, headers, json.dumps(doc).encode("utf-8")
        if method == "GET" and path == "scan":
            q = dict(urllib.parse.parse_qsl(env.get("QUERY_STRING", "")))
            return 200, headers, json.dumps(r.scan(q.get("uplink", "wifi"))).encode("utf-8")
        if method == "GET" and path == "name_presets":
            q = dict(urllib.parse.parse_qsl(env.get("QUERY_STRING", "")))
            return 200, headers, json.dumps({"presets": r.name_presets(q.get("first_name"))}).encode("utf-8")
        if method == "GET" and path == "diagnostics.txt":
            headers["Content-Type"] = "text/plain; charset=utf-8"
            headers["Content-Disposition"] = "attachment; filename=satmux-diagnostics.txt"
            return 200, headers, r.diagnostics_txt().encode("utf-8")
        if method == "GET" and path == "signin-trace.json":
            headers["Content-Type"] = "application/json; charset=utf-8"
            headers["Content-Disposition"] = "attachment; filename=satmux-signin-trace.json"
            return 200, headers, r.signin_trace_json().encode("utf-8")
        if method == "POST":
            if len(body or "") > 16384:
                raise ApiError("Too large.", 413)
            data = json.loads(body or "{}")
            res = r.act(path, data, remote, session)
            if path == "setup_wifi":   # the password was just set: sign this browser in
                headers["Set-Cookie"] = f"satmux_session={r.new_session()}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_S}"
            return 200, headers, json.dumps(res).encode("utf-8")
        raise ApiError("Not found.", 404)
    except ApiError as e:
        return e.status, headers, json.dumps({"error": str(e)}).encode("utf-8")
    except ValueError:
        return 400, headers, json.dumps({"error": "Bad request."}).encode("utf-8")


def handle(env, body, router=None):
    """One request -> (status, headers, body_str). Kept apart from stdin/stdout for tests."""
    status, headers, data = handle_bytes(env, body, router)
    return status, headers, data.decode("utf-8", "replace") if isinstance(data, bytes) else data


REASON = {200: "OK", 201: "Created", 204: "No Content", 301: "Moved Permanently", 302: "Found",
          303: "See Other", 307: "Temporary Redirect", 308: "Permanent Redirect",
          400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
          405: "Method Not Allowed", 409: "Conflict", 413: "Too Large", 502: "Bad Gateway"}


def cgi_main():
    env = dict(os.environ)
    n = int(env.get("CONTENT_LENGTH") or 0)
    lim = PORTAL_PROXY_BODY_MAX if env.get("PATH_INFO", "").startswith(PORTAL_PROXY_PREFIX + "/") else 20000
    body = sys.stdin.read(min(n, lim)) if n else ""
    status, headers, out = handle_bytes(env, body)
    data = out.encode("utf-8") if isinstance(out, str) else out
    head = f"Status: {status} {REASON.get(status, 'Error')}\r\n"
    for k, v in headers.items():
        head += f"{k}: {v}\r\n"
    sys.stdout.buffer.write(head.encode("latin-1") + b"\r\n" + data)
    sys.stdout.buffer.flush()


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
        if k == "CONTENT_TYPE":
            env["CONTENT_TYPE"] = v.strip()
        elif k in ("HOST", "COOKIE", "X_SATMUX_TOKEN", "X_REAL_IP", "CONTENT_LENGTH",
                   "ACCEPT", "X_CSRF_TOKEN", "X_XSRF_TOKEN", "X_REQUESTED_WITH", "REFERER", "ORIGIN"):
            env["HTTP_" + k] = v.strip()
    path, q, query = target.partition("?")
    env["PATH_INFO"] = path[len(API_PREFIX):] if path.startswith(API_PREFIX) else path
    if q:
        env["QUERY_STRING"] = query   # scan?uplink=wifi2
    env["REMOTE_ADDR"] = env.pop("HTTP_X_REAL_IP", "")
    n = int(env.pop("HTTP_CONTENT_LENGTH", "0") or 0)
    lim = PORTAL_PROXY_BODY_MAX if env["PATH_INFO"].startswith(PORTAL_PROXY_PREFIX + "/") else 20000
    if n > lim:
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
            status, headers, out = 413, {"Content-Type": "application/json"}, json.dumps({"error": "Too large."}).encode("utf-8")
        elif env.get("PATH_INFO", "").startswith(PORTAL_PROXY_PREFIX + "/"):
            status, headers, out = handle_bytes(env, body)
        else:
            status, headers, out = handle(env, body)
        data = out.encode("utf-8") if isinstance(out, str) else out
        head = f"HTTP/1.0 {status} {REASON.get(status, 'Error')}\r\nContent-Length: {len(data)}\r\nConnection: close\r\n"
        head += "".join(f"{k}: {v}\r\n" for k, v in headers.items())
        conn.sendall(head.encode("latin-1") + b"\r\n" + data)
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
        Router().sample_run()
    elif cmd == "portal":
        Router().sync_portal(fresh=True)
    elif cmd == "airplane":
        Router().airplane(sys.argv[2:3] == ["on"])
    elif cmd == "wifi-range":
        Router().apply_wifi_range()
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
