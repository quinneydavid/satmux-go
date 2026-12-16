#!/usr/bin/env python3
"""
satmux — inflight satellite TCP multiplexer, 1-RTT accelerator and packet-tunnel relay.

One file, Python 3.9+ standard library only. Run it on a small Linux VM ("ground relay") close to
where the satellite link reaches fiber, and run a client on the laptop / phone.

Wire protocol: see docs/PROTOCOL.md. Summary:

* Carrier v4 (default, port 8444): TLS 1.3 with a pinned self-signed certificate, then a PSK
  challenge-response bound to that certificate, then multiplexed frames (header "!BIH":
  type u8, stream id u32, payload length u16).
* Stream mode: FT_OPEN host\\0port opens a TCP stream on the ground. The client answers its local
  SOCKS5 / HTTP CONNECT app at once and sends FT_OPEN + the app's first bytes (the TLS
  ClientHello) in the same burst (0-RTT open). TLS stays end to end between the app and the origin.
* Fetch mode: FT_FETCH asks the ground to do DNS + verified TLS + redirects and stream back a
  zlib-compressed response (1 satellite RTT).
* Packet mode (new in v4): FT_TUN_OPEN / FT_TUN_CONFIG / FT_IP carry whole IP packets for the
  native iOS / macOS VPN apps. The ground forwards them through a TUN device with NAT.
* Carrier v3 (legacy, upstream satmux): plaintext frames after a PSK handshake. Off by default,
  enable with --legacy-port for old clients.
"""
import argparse
import asyncio
import fcntl
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import zlib

__version__ = "0.9.4"

HDR_FMT = "!BIH"
HDR_LEN = struct.calcsize(HDR_FMT)
MAX_CHUNK = 16384
MAX_PAYLOAD = 65535

FT_OPEN = 1          # host + \x00 + uint16_be(port)
FT_DATA_RAW = 4      # raw bytes
FT_DATA_ZLIB = 5     # zlib-compressed bytes
FT_FIN = 6           # clean EOF (half close)
FT_RST = 7           # abort; v4 payload: optional u8 reason
FT_PING = 8          # opaque payload (8B float64 timestamp), echoed in FT_PONG
FT_PONG = 9
FT_FETCH = 10        # v4: zlib(request text); v3: seq + keystream(zlib(request text))
FT_DATA_ENC = 11     # v3 only: seq + keystream(zlib(bytes))
FT_TUN_OPEN = 12     # v4, sid 0: JSON request for a packet session
FT_TUN_CONFIG = 13   # v4, sid 0: JSON answer (address, dns, mtu) or {"error": ...}
FT_IP = 14           # v4, sid 0: exactly one IP packet
FT_GOAWAY = 15       # v4, sid 0: JSON {"reason": ...}; server closes the carrier after it

RST_CONNECT_FAILED = 1
RST_POLICY = 2
RST_LIMIT = 3
RST_PROTOCOL = 4
RST_UNSUPPORTED = 5

V4_MAGIC = b"SMX4"
V4_VERSION = 4
V4_CLIENT_HELLO_LEN = 4 + 1 + 1 + 16 + 32
V4_FLAG_PACKET = 0x01
V4_ALPN = "satmux/4"
# v5: the client speaks first with a timestamped, keyed hello, so the relay reveals nothing to a
# client without a key; anything else gets a plain web server's "404 Not Found".
V5_MAGIC = b"SMX5"
V5_VERSION = 5
V5_CLIENT_HELLO_LEN = 4 + 1 + 1 + 16 + 8 + 16 + 32
V5_ALPN = "http/1.1"
DECOY_BODY = (b"<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n"
              b"<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n")
DECOY_RESPONSE = (b"HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Type: text/html\r\n"
                  b"Content-Length: " + str(len(DECOY_BODY)).encode() + b"\r\nConnection: close\r\n\r\n" + DECOY_BODY)
STATS_HOST = "stats.satmux"      # OPEN to this name reaches the relay's own stats page
RTT_PROBE = b"\x00satmux-rtt"    # relay-initiated PING payload prefix (+ float64 monotonic time)


def log(*parts):
    print(time.strftime("%Y-%m-%dT%H:%M:%S"), *parts, flush=True)


# ======================== small helpers ========================

def tune_socket(sock, mss: int = 1280):
    opts = [
        (socket.IPPROTO_TCP, socket.TCP_NODELAY, 1),
        (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1),
    ]
    # No fixed SO_RCVBUF/SO_SNDBUF: on Linux a fixed size switches off TCP's buffer autotuning and is
    # capped by net.core.[rw]mem_max (208 KB by default), which held one long transfer on a 600 ms
    # link to well under 1 Mbit. Autotuning grows the window to the path (tcp_rmem/tcp_wmem max).
    if os.environ.get("SATMUX_FIXED_SOCKBUF"):   # the old behaviour, for comparison in the lab
        opts += [(socket.SOL_SOCKET, socket.SO_RCVBUF, 2097152), (socket.SOL_SOCKET, socket.SO_SNDBUF, 2097152)]
    if sys.platform.startswith("linux"):
        opts += [
            (socket.IPPROTO_TCP, getattr(socket, "TCP_KEEPIDLE", 4), 30),
            (socket.IPPROTO_TCP, getattr(socket, "TCP_KEEPINTVL", 5), 10),
            (socket.IPPROTO_TCP, getattr(socket, "TCP_KEEPCNT", 6), 6),
            (socket.IPPROTO_TCP, 2, mss),          # TCP_MAXSEG
            (socket.IPPROTO_TCP, 13, b"bbr"),      # TCP_CONGESTION
        ]
    for level, opt, val in opts:
        try:
            sock.setsockopt(level, opt, val)
        except Exception:
            pass


def xor_keystream(subkey: bytes, seq: int, data: bytes) -> bytes:
    """v3 legacy: XOR with BLAKE2b-512 counter blocks."""
    n = len(data)
    if n == 0:
        return b""
    blocks = (n + 63) // 64
    ks = b"".join(
        hashlib.blake2b(struct.pack("!QQ", seq, blk), key=subkey, digest_size=64).digest()
        for blk in range(blocks)
    )[:n]
    return (int.from_bytes(data, "little") ^ int.from_bytes(ks, "little")).to_bytes(n, "little")


class ProtocolError(Exception):
    pass


class ClockSkew(Exception):
    """A v5 hello with a valid key but a timestamp outside the window: refused, never banned."""


class ReplayCache:
    """Client nonces of accepted v5 hellos, kept as long as their timestamp is inside the window.
    Only hellos with a valid MAC are added, so a flood without a key cannot fill it."""

    def __init__(self, window: float, limit: int = 200_000):
        self.window, self.limit = window, limit
        self.seen = {}

    def add(self, cnonce: bytes, ts: int) -> bool:
        now = time.time()
        if len(self.seen) > self.limit // 2:
            self.seen = {k: v for k, v in self.seen.items() if v > now}
        if cnonce in self.seen or len(self.seen) >= self.limit:
            return False
        self.seen[cnonce] = ts + 2 * self.window
        return True


def bounded_inflate(data: bytes, limit: int) -> bytes:
    """zlib-decompress, refusing output larger than limit (decompression bomb guard)."""
    d = zlib.decompressobj()
    try:
        out = d.decompress(data, limit)
    except zlib.error as e:
        raise ProtocolError(f"bad zlib data: {e}")
    if d.unconsumed_tail:
        raise ProtocolError("zlib payload expands beyond limit")
    return out


STREAM_ZLIB_LEVEL = 1   # plain-text streams: level 1 keeps most of level 6's saving at a fraction of the CPU


class StreamCompression:
    """Per-stream choice: compress only what shrinks. Encrypted data (TLS from its first record,
    SSH, anything already compressed) gets no zlib at all once seen, so the relay spends no CPU on
    data that cannot shrink."""
    __slots__ = ("level", "misses")

    def __init__(self, port: int):
        self.level = 0 if port == 443 else STREAM_ZLIB_LEVEL
        self.misses = 0

    def first(self, data: bytes):
        if self.level and len(data) >= 3 and data[0] in (0x14, 0x15, 0x16, 0x17) and data[1] == 3:
            self.level = 0      # a TLS record

    def sent(self, buf: bytes):
        """After pack_data: a raw frame from a compressing stream means zlib did not help."""
        if self.level and buf[0] == FT_DATA_RAW and len(buf) > HDR_LEN + 128:
            self.misses += 1
            if self.misses >= 2:
                self.level = 0


def is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def frame(ftype: int, sid: int, payload: bytes = b"") -> bytes:
    if len(payload) > MAX_PAYLOAD:
        raise ValueError("payload too large for one frame")
    return struct.pack(HDR_FMT, ftype, sid, len(payload)) + payload


def v4_client_mac(psk: bytes, nonce: bytes, flags: int, sess_id: bytes, cert_hash: bytes) -> bytes:
    msg = b"satmux/4 client" + nonce + bytes([V4_VERSION, flags]) + sess_id + cert_hash
    return hmac.new(psk, msg, hashlib.sha256).digest()


def v4_server_mac(psk: bytes, nonce: bytes, sess_id: bytes, cert_hash: bytes) -> bytes:
    return hmac.new(psk, b"satmux/4 server" + nonce + sess_id + cert_hash, hashlib.sha256).digest()


# Keyring pushes (from the key authority, satmuxctl): an HTTP POST on the carrier port, from
# an allowed admin network only, signed with Ed25519; anyone else gets the decoy 404.
ADMIN_PATH = b"/.well-known/satmux/keyring"
ADMIN_LABEL = b"satmux/keyring/1\n"
ADMIN_MAX_BODY = 65536
# The regions document satmuxctl sends along with a keyring push (signed separately, so relays
# before 0.6 still accept the push): handed to this relay's devices, who start regions through it.
REGIONS_LABEL = b"satmux/regions/1\n"
ADMIN_MAX_AGE = 600


# Pairing: a new relay installed with `--pair CODE@HOME` posts {code, name, addr, port, pin} here,
# on the home relay's carrier port. The home relay keeps it (in memory, bounded) only when satmuxctl
# issued that code (its pushes carry the open codes) and hands it to satmuxctl with the next push's
# report; the user approves it on the page. The request carries no secret.
PAIR_PATH = b"/.well-known/satmux/pair"
PAIR_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"   # no 0/O, 1/I
PAIR_CODE_RE = re.compile(f"^[{PAIR_ALPHABET}]{{4}}$")
PAIR_MAX_BODY = 1024
PAIR_TTL = 900            # a request is kept this long
PAIR_MAX = 32             # requests kept at once
PAIR_PER_CODE = 4         # requests kept per code (from different addresses)
PAIR_PORT = 8444
PAIR_NAME_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")
PAIR_ADDR_RE = re.compile(r"^[A-Za-z0-9.:\[\]-]{1,262}$")


def parse_pair_request(body: bytes) -> dict:
    """Checks a pairing request body; returns {code, name, addr, port, pin}. ValueError when bad."""
    doc = json.loads(body)
    if not isinstance(doc, dict):
        raise ValueError("not an object")
    code = str(doc.get("code", "")).upper()
    pin = doc.get("pin")
    name = doc.get("name") or ""
    addr = doc.get("addr") or ""
    port = doc.get("port", PAIR_PORT)
    if not PAIR_CODE_RE.match(code):
        raise ValueError("bad code")
    if not (isinstance(pin, str) and re.fullmatch(r"[0-9a-f]{64}", pin)):
        raise ValueError("bad pin")
    if not isinstance(name, str) or (name and not PAIR_NAME_RE.match(name)):
        raise ValueError("bad name")
    if not isinstance(addr, str) or (addr and not PAIR_ADDR_RE.match(addr)):
        raise ValueError("bad addr")
    if not isinstance(port, int) or isinstance(port, bool) or not 0 < port < 65536:
        raise ValueError("bad port")
    return {"code": code, "name": name, "addr": addr, "port": port, "pin": pin}


def parse_pair_spec(spec: str) -> tuple:
    """"K7XQ@vpn.example.com", "k7xq@203.0.113.7:993" or "K7XQ@[2001:db8::1]:8444" -> (code, host, port)."""
    code, sep, hostport = spec.partition("@")
    code = code.strip().upper()
    if not sep or not PAIR_CODE_RE.match(code) or not hostport:
        raise ValueError(f"--pair {spec!r}: expected CODE@HOST")
    host, port = hostport, PAIR_PORT
    if hostport.startswith("["):
        host, _, rest = hostport[1:].partition("]")
        if rest:
            port = int(rest.lstrip(":"))
    elif hostport.count(":") == 1:
        host, _, p = hostport.partition(":")
        port = int(p)
    if not host or not 0 < port < 65536:
        raise ValueError(f"--pair {spec!r}: expected CODE@HOST")
    return code, host, port


def pair_request(spec: str, pin_hex: str, name: str = "", addr: str = "", port: int = 0,
                 home_pin: str = "", timeout: float = 10) -> bool:
    """Posts one pairing request to the home relay. True when it was taken (204), False when not
    (the code is not open there yet, or is unknown). With `home_pin` the home relay's certificate
    must match it; without, the first certificate is trusted (nothing secret is sent)."""
    code, host, hport = parse_pair_spec(spec)
    body = json.dumps({"code": code, "name": name.lower(), "addr": addr, "port": port or PAIR_PORT,
                       "pin": pin_hex}, separators=(",", ":")).encode()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["http/1.1"])
    with socket.create_connection((host, hport), timeout=timeout) as raw, ctx.wrap_socket(raw) as tls:
        seen = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
        if home_pin and home_pin.lower() != seen:
            raise ConnectionError(f"{host} presented another certificate ({seen[:12]}…)")
        tls.sendall(f"POST {PAIR_PATH.decode()} HTTP/1.1\r\nHost: relay\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)
        answer = b""
        while len(answer) < 4096:
            chunk = tls.recv(4096)
            if not chunk:
                break
            answer += chunk
    return answer.startswith(b"HTTP/1.1 204")


def pair_until_taken(spec: str, pin_hex: str, name: str = "", addr: str = "", port: int = 0,
                     home_pin: str = "", wait: float = PAIR_TTL, sleep=time.sleep) -> bool:
    """Retries a pairing request (satmuxctl may not have told the home relay about the code yet)
    until it is taken or `wait` seconds pass: after 0, 10, 30 s, then every minute (well under
    the home relay's ban threshold for unknown requests)."""
    t0, n = time.monotonic(), 0
    while True:
        try:
            if pair_request(spec, pin_hex, name, addr, port, home_pin):
                log(f"[satmux] pairing request sent to {spec.partition('@')[2]}: approve it on the page")
                return True
        except (OSError, ValueError) as e:
            log(f"[satmux] pairing: {e}")
        delay = (10, 20, 30)[n] if n < 3 else 60
        n += 1
        if time.monotonic() - t0 + delay > wait:
            log("[satmux] pairing code not accepted: make a new one on the page")
            return False
        sleep(delay)


class AdminPushed(Exception):
    """A keyring push was handled on the carrier port (not a failed client)."""


def keyring_push_message(doc: dict) -> bytes:
    """The bytes a keyring push signs: label + canonical JSON of relay, serial, issued, keyring."""
    body = {k: doc[k] for k in ("relay", "serial", "issued", "keyring")}
    return ADMIN_LABEL + json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def regions_push_message(doc: dict) -> bytes:
    """The bytes the regions document signs: label + canonical JSON of relay, serial, regions."""
    body = {"relay": doc["relay"], "serial": doc["serial"], "regions": doc["regions"]}
    return REGIONS_LABEL + json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def ed25519_verify(pubkey_path: str, message: bytes, sig: bytes) -> bool:
    """Ed25519 signature check with the openssl CLI (the relay needs openssl anyway)."""
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        m, sg = os.path.join(d, "m"), os.path.join(d, "s")
        with open(m, "wb") as f:
            f.write(message)
        with open(sg, "wb") as f:
            f.write(sig)
        r = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pubkey_path, "-rawin",
                            "-in", m, "-sigfile", sg], capture_output=True)
        return r.returncode == 0


def v5_client_mac(psk: bytes, flags: int, sess_id: bytes, ts: int, cnonce: bytes, cert_hash: bytes) -> bytes:
    msg = b"satmux/5 client" + bytes([V5_VERSION, flags]) + sess_id + struct.pack("!Q", ts) + cnonce + cert_hash
    return hmac.new(psk, msg, hashlib.sha256).digest()


def v5_server_mac(psk: bytes, cnonce: bytes, sess_id: bytes, cert_hash: bytes) -> bytes:
    return hmac.new(psk, b"satmux/5 server" + cnonce + sess_id + cert_hash, hashlib.sha256).digest()


def v5_client_hello(psk: bytes, flags: int, sess_id: bytes, cert_hash: bytes, ts=None, cnonce=None):
    """Returns (hello, cnonce). The hello is sent right after TLS, before the relay says anything."""
    ts = int(time.time()) if ts is None else ts
    cnonce = cnonce or os.urandom(16)
    return (V5_MAGIC + bytes([V5_VERSION, flags]) + sess_id + struct.pack("!Q", ts) + cnonce
            + v5_client_mac(psk, flags, sess_id, ts, cnonce, cert_hash)), cnonce


def v3_keys(psk: bytes, nonce: bytes, sess_id: bytes):
    c2s = hmac.new(psk, b"ORB-V3-C2S" + nonce + sess_id, hashlib.sha256).digest()
    s2c = hmac.new(psk, b"ORB-V3-S2C" + nonce + sess_id, hashlib.sha256).digest()
    return c2s, s2c


def cert_pin_from_pem(path: str) -> bytes:
    with open(path, "r", encoding="ascii") as f:
        der = ssl.PEM_cert_to_DER_cert(f.read())
    return hashlib.sha256(der).digest()


RELAY_KEY_LABEL = b"satmux/relay-key|"


def relay_key(device_key: bytes, relay_name: str) -> bytes:
    """The key a device uses with one relay: HMAC-SHA256(device key, label | relay name).
    A relay holds only the keys derived for its own name, so a relay that is broken into (a cloud
    VM) yields nothing that works on any other relay. The name is the host as written in the
    profile, lower-cased."""
    return hmac.new(device_key, RELAY_KEY_LABEL + relay_name.strip().lower().rstrip(".").encode(), hashlib.sha256).digest()


def _host_port(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host and not host.startswith("[") else f"{host}:{port}"


def make_profile_uri(host: str, port: int, psk_hex: str, pin_hex: str, name: str = "", proto: int = 0,
                     alt_ports=(), relays=(), kd: bool = False) -> str:
    """proto=5 tells clients to use the v5 handshake; without it they use v4 (relays before 0.3).
    alt_ports: more ports of the same relay, tried in turn when `port` does not connect (e.g. 443
    behind 8444, for networks that block ports other than 443). Put 8444 first: a cabin's 443
    proxy accepts connections and drops them later, so clients never fall back away from it.
    relays: more relays as (host, port, pin_hex); clients use the one that answers fastest.
    kd: psk_hex is a device key and each relay's key is relay_key(psk, relay host)."""
    q = [("pin", pin_hex)]
    if name:
        q.append(("name", name))
    if proto:
        q.append(("proto", str(proto)))
    alt = [int(x) for x in alt_ports if int(x) != port]
    if alt:
        q.append(("alt", ",".join(str(x) for x in alt)))
    if kd:
        q.append(("kd", "1"))
    for r_host, r_port, r_pin in relays:
        q.append(("relay", f"{_host_port(r_host, int(r_port))}~{r_pin}"))
    return f"satmux://{psk_hex}@{_host_port(host, port)}?{urllib.parse.urlencode(q, safe=':[]~,')}"


def _parse_relay(value: str) -> dict:
    where, sep, pin_hex = value.rpartition("~")
    hostpart, colon, port_s = where.rpartition(":")
    if not sep or not colon or not hostpart:
        raise ValueError(f"bad relay entry {value!r}: need host:port~pin")
    host = hostpart[1:-1] if hostpart.startswith("[") and hostpart.endswith("]") else hostpart
    pin = bytes.fromhex(pin_hex)
    port = int(port_s)
    if len(pin) != 32 or not 0 < port < 65536 or not host:
        raise ValueError(f"bad relay entry {value!r}")
    return {"host": host, "port": port, "pin": pin}


def parse_profile_uri(uri: str) -> dict:
    p = urllib.parse.urlsplit(uri)
    if p.scheme != "satmux":
        raise ValueError("not a satmux:// profile")
    pairs = urllib.parse.parse_qsl(p.query)
    q = dict(pairs)
    psk = bytes.fromhex(p.username or "")
    pin = bytes.fromhex(q.get("pin", ""))
    if len(psk) < 16 or len(pin) != 32 or not p.hostname:
        raise ValueError("profile needs a psk (>=16 bytes hex), host and a 32-byte pin")
    proto = int(q.get("proto", "4") or 4)
    if proto not in (4, 5):
        raise ValueError(f"unsupported profile proto {proto}")
    alt = [int(x) for x in q.get("alt", "").split(",") if x.strip()]
    if any(not 0 < x < 65536 for x in alt):
        raise ValueError("bad alt port")
    kd = q.get("kd", "0") == "1"
    relays = [_parse_relay(v) for k, v in pairs if k == "relay"]
    return {"host": p.hostname, "port": p.port or 8444, "psk": psk, "pin": pin, "name": q.get("name", ""),
            "proto": proto, "alt_ports": alt, "kd": kd, "relays": relays}


def profile_endpoints(prof: dict) -> list:
    """Every relay of a profile as {host, port, pin, psk}, the profile's own relay first; psk is the
    key to use with that relay (derived per relay when the profile says kd=1)."""
    out = []
    for r in [{"host": prof["host"], "port": prof["port"], "pin": prof["pin"]}] + prof.get("relays", []):
        psk = relay_key(prof["psk"], r["host"]) if prof.get("kd") else prof["psk"]
        out.append(dict(r, psk=psk))
    return out


# ======================== IPv4 packet helpers ========================

def ip_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def ipv4_header(pkt: bytes):
    """Returns (ihl_bytes, total_len, proto, src, dst) or None when not a sane IPv4 packet."""
    if len(pkt) < 20 or pkt[0] >> 4 != 4:
        return None
    ihl = (pkt[0] & 0x0F) * 4
    total = struct.unpack("!H", pkt[2:4])[0]
    if ihl < 20 or total < ihl or total > len(pkt):
        return None
    return ihl, total, pkt[9], pkt[12:16], pkt[16:20]


def flow_hash(pkt: bytes) -> int:
    h = ipv4_header(pkt)
    if not h:
        return 0
    ihl, _total, proto, src, dst = h
    ports = pkt[ihl:ihl + 4] if proto in (6, 17) else b""
    a, b = sorted([src + ports[:2], dst + ports[2:4]])
    return zlib.crc32(bytes([proto]) + a + b)


def loopback_reply(pkt: bytes):
    """Test backend: answers ICMP echo and echoes UDP, as if the internet were a mirror."""
    h = ipv4_header(pkt)
    if not h:
        return None
    ihl, total, proto, src, dst = h
    pkt = pkt[:total]
    hdr = bytearray(pkt[:ihl])
    hdr[12:16], hdr[16:20] = dst, src
    hdr[8] = 64
    hdr[10:12] = b"\x00\x00"
    hdr[10:12] = struct.pack("!H", ip_checksum(bytes(hdr)))
    body = bytearray(pkt[ihl:])
    if proto == 1 and len(body) >= 8 and body[0] == 8:
        body[0] = 0
        body[2:4] = b"\x00\x00"
        body[2:4] = struct.pack("!H", ip_checksum(bytes(body)))
    elif proto == 17 and len(body) >= 8:
        body[0:2], body[2:4] = body[2:4], body[0:2]
        body[6:8] = b"\x00\x00"  # UDP checksum is optional over IPv4
    else:
        return None
    return bytes(hdr) + bytes(body)


# ======================== keys, limits, policy ========================

class Keyring:
    """PSKs the server accepts. File format, one per line: `<name> <hex psk> [expires=YYYY-MM-DD]`.
    Several keys may be active at once (rotation: add the new key, move clients, remove the old).
    The file is re-read on SIGHUP; carriers authenticated with a removed or expired key get GOAWAY."""

    def __init__(self, path: str = "", single_hex: str = ""):
        self.path = path
        self.single_hex = single_hex
        self.keys = {}
        self.reload()

    @staticmethod
    def parse(text: str) -> dict:
        keys = {}
        for n, line in enumerate(text.splitlines(), 1):
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) < 2:
                raise ValueError(f"keyring line {n}: need '<name> <hex>'")
            name, hx = parts[0], parts[1]
            psk = bytes.fromhex(hx)
            if len(psk) < 16:
                raise ValueError(f"keyring line {n}: psk shorter than 16 bytes")
            expires = None
            for extra in parts[2:]:
                if extra.startswith("expires="):
                    expires = time.mktime(time.strptime(extra[8:], "%Y-%m-%d"))
            keys[name] = {"psk": psk, "expires": expires}
        return keys

    def reload(self):
        keys = {}
        if self.path:
            with open(self.path, "r", encoding="utf-8") as f:
                keys.update(self.parse(f.read()))
        if self.single_hex:
            psk = bytes.fromhex(self.single_hex)
            if len(psk) < 16:
                raise ValueError("psk shorter than 16 bytes")
            keys.setdefault("default", {"psk": psk, "expires": None})
        if not keys:
            raise ValueError("no PSK configured (--keyring or --psk-hex / SATMUX_PSK)")
        self.keys = keys

    def active(self):
        now = time.time()
        return [(n, k["psk"]) for n, k in self.keys.items() if k["expires"] is None or k["expires"] > now]

    def is_active(self, name: str) -> bool:
        return any(n == name for n, _ in self.active())


class TokenBucket:
    def __init__(self, rate: float, burst: float):
        self.rate, self.burst = rate, burst
        self.tokens, self.ts = burst, time.monotonic()

    def take(self, n: float = 1.0) -> bool:
        now = time.monotonic()
        self.tokens = min(self.burst, self.tokens + (now - self.ts) * self.rate)
        self.ts = now
        if self.tokens >= n:
            self.tokens -= n
            return True
        return False


class Guard:
    """Per source address: handshake rate limit and a temporary ban after repeated auth failures."""

    def __init__(self, rate=2.0, burst=20, max_failures=5, window=60.0, ban_s=300.0):
        self.rate, self.burst = rate, burst
        self.max_failures, self.window, self.ban_s = max_failures, window, ban_s
        self.buckets = {}
        self.failures = {}
        self.banned = {}

    def allow(self, ip: str) -> bool:
        now = time.monotonic()
        if self.banned.get(ip, 0) > now:
            return False
        b = self.buckets.get(ip)
        if b is None:
            if len(self.buckets) > 10000:
                self.buckets.clear()
            b = self.buckets[ip] = TokenBucket(self.rate, self.burst)
        return b.take()

    def fail(self, ip: str) -> bool:
        if self.max_failures <= 0:
            return False
        now = time.monotonic()
        lst = [t for t in self.failures.get(ip, []) if now - t < self.window] + [now]
        self.failures[ip] = lst
        if len(lst) >= self.max_failures:
            self.banned[ip] = now + self.ban_s
            self.failures.pop(ip, None)
            return True
        return False


class EgressPolicy:
    """Which destinations the ground relay may reach. Default: only globally routable unicast
    addresses, so a client cannot use the relay against the VM itself, its cloud metadata service
    or the provider's private network."""

    def __init__(self, allow_private: bool = False, allow_cidrs=(), deny_cidrs=(), deny_ports=(25,)):
        self.allow_private = allow_private
        self.allow = [ipaddress.ip_network(c, strict=False) for c in allow_cidrs]
        self.deny = [ipaddress.ip_network(c, strict=False) for c in deny_cidrs]
        self.deny_ports = set(deny_ports)

    def ip_allowed(self, ip) -> bool:
        if isinstance(ip, (str, bytes)):
            ip = ipaddress.ip_address(ip)
        if getattr(ip, "ipv4_mapped", None):
            ip = ip.ipv4_mapped
        if any(ip in n for n in self.deny):
            return False
        if any(ip in n for n in self.allow):
            return True
        if ip.is_multicast or ip.is_unspecified:
            return False
        return self.allow_private or ip.is_global

    def port_allowed(self, port: int) -> bool:
        return 0 < port < 65536 and port not in self.deny_ports

    async def resolve(self, host: str, port: int):
        """Resolve and keep only allowed addresses (connect to these, never re-resolve: no DNS rebinding)."""
        if not self.port_allowed(port):
            raise PermissionError(f"port {port} not allowed")
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as e:
            raise ConnectionError(f"resolve {host}: {e}")
        addrs = []
        for _fam, _t, _p, _c, sa in infos:
            if sa[0] not in addrs and self.ip_allowed(sa[0]):
                addrs.append(sa[0])
        if not addrs:
            raise PermissionError(f"{host} resolves only to addresses the relay may not reach")
        return addrs


class Metrics:
    def __init__(self):
        self.c = {}
        self.started = time.time()

    def inc(self, name: str, n: int = 1):
        self.c[name] = self.c.get(name, 0) + n

    def render(self, gauges: dict) -> str:
        lines = []
        for k, v in sorted({**self.c, **gauges}.items()):
            lines.append(f"satmux_{k} {v}")
        lines.append(f"satmux_uptime_seconds {int(time.time() - self.started)}")
        return "\n".join(lines) + "\n"


class StatsRecorder:
    """Efficiency statistics for the stats page: per-minute buckets (24 h), per key, saved to disk.

    wire_*      every carrier byte (frame headers + payloads, inside TLS; TLS overhead not counted)
    payload_*   application bytes carried in stream / fetch DATA frames, before compression
    dwire_*     the wire bytes of those DATA frames: payload - dwire = what zlib saved
    tun_*       packet-mode bytes
    rtt_saved   estimated satellite round trips the client did not have to wait for
    """
    COUNTERS = ("wire_up", "wire_down", "payload_up", "payload_down", "dwire_up", "dwire_down", "opens",
                "fetches", "redirects", "rtt_saved", "tun_bytes_up", "tun_bytes_down", "tun_packets_up",
                "tun_packets_down", "drops", "denied", "handshakes", "auth_failures")
    KEY_COUNTERS = ("wire_up", "wire_down", "payload_up", "payload_down", "dwire_up", "dwire_down", "opens",
                    "fetches", "tun_bytes_up", "tun_bytes_down", "rtt_saved")
    SAMPLES = ("rtt", "connect")
    KEEP_MINUTES = 1440
    SAMPLE_CAP = 40

    def __init__(self, path: str = ""):
        self.path = path
        self.buckets = []
        self.totals = dict.fromkeys(self.COUNTERS, 0)
        self.first_start = time.time()
        self.extra = {}   # persisted alongside the counters (Places keeps its lookups here)
        if path and os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as f:
                    saved = json.load(f)
                self.buckets = [b for b in saved.get("buckets", []) if isinstance(b, dict) and "t" in b]
                self.totals.update({k: v for k, v in saved.get("totals", {}).items() if k in self.totals})
                self.first_start = saved.get("first_start", self.first_start)
                self.extra = saved.get("extra", {}) if isinstance(saved.get("extra"), dict) else {}
            except Exception as e:
                log(f"[satmux-server] ignoring unreadable stats file {path}: {e}")

    def _bucket(self, now=None):
        minute = int((now or time.time()) // 60 * 60)
        if not self.buckets or self.buckets[-1]["t"] != minute:
            self.buckets.append({"t": minute, "keys": {}, "rtt": [], "connect": [], "egress": {}})
            if len(self.buckets) > self.KEEP_MINUTES:
                del self.buckets[: len(self.buckets) - self.KEEP_MINUTES]
        return self.buckets[-1]

    def add(self, field: str, n: int = 1, key: str = ""):
        if not n:
            return
        b = self._bucket()
        b[field] = b.get(field, 0) + n
        self.totals[field] = self.totals.get(field, 0) + n
        if key and field in self.KEY_COUNTERS:
            kb = b["keys"].setdefault(key, {})
            kb[field] = kb.get(field, 0) + n

    def sample(self, field: str, value: float):
        lst = self._bucket()[field]
        if len(lst) < self.SAMPLE_CAP:
            lst.append(round(value, 1))
        else:  # keep a spread without unbounded growth
            lst[int(value * 7919) % self.SAMPLE_CAP] = round(value, 1)

    def add_egress(self, ip: str, carrier: bool = False, rtt=None):
        """Per client exit address (where the plane's traffic reaches the internet): carriers and RTT."""
        eg = self._bucket().setdefault("egress", {}).setdefault(ip, {"n": 0, "rtt": []})
        if carrier:
            eg["n"] += 1
        if rtt is not None and len(eg["rtt"]) < 20:
            eg["rtt"].append(round(rtt, 1))

    def gauge(self, field: str, value):
        self._bucket()[field] = value

    @staticmethod
    def pct(values, q):
        if not values:
            return None
        v = sorted(values)
        return v[min(len(v) - 1, int(round(q * (len(v) - 1))))]

    def snapshot(self, minutes: int = 60, now=None) -> dict:
        now = now or time.time()
        minutes = max(5, min(int(minutes), self.KEEP_MINUTES))
        end = int(now // 60 * 60)
        start = end - (minutes - 1) * 60
        by_t = {b["t"]: b for b in self.buckets if b["t"] >= start}
        series = {k: [] for k in ("t", "payload", "wire", "rtt_p50", "rtt_p90", "opens", "fetches", "tun_bytes")}
        window = dict.fromkeys(self.COUNTERS, 0)
        rtts, connects, keys, egress = [], [], {}, {}
        for t in range(start, end + 60, 60):
            b = by_t.get(t, {})
            series["t"].append(t)
            series["payload"].append(b.get("payload_up", 0) + b.get("payload_down", 0))
            series["wire"].append(b.get("dwire_up", 0) + b.get("dwire_down", 0))
            series["rtt_p50"].append(self.pct(b.get("rtt", []), 0.5))
            series["rtt_p90"].append(self.pct(b.get("rtt", []), 0.9))
            series["opens"].append(b.get("opens", 0))
            series["fetches"].append(b.get("fetches", 0))
            series["tun_bytes"].append(b.get("tun_bytes_up", 0) + b.get("tun_bytes_down", 0))
            for k in self.COUNTERS:
                window[k] += b.get(k, 0)
            rtts += b.get("rtt", [])
            connects += b.get("connect", [])
            for ip, eg in b.get("egress", {}).items():
                agg = egress.setdefault(ip, {"carriers": 0, "rtt": [], "first_seen": t})
                agg["carriers"] += eg.get("n", 0)
                agg["rtt"] += eg.get("rtt", [])
                agg["last_seen"] = t
            for name, kb in b.get("keys", {}).items():
                agg = keys.setdefault(name, dict.fromkeys(self.KEY_COUNTERS, 0))
                agg["last_seen"] = max(agg.get("last_seen", 0), t)
                for k, v in kb.items():
                    agg[k] = agg.get(k, 0) + v
        window.update(rtt_p50=self.pct(rtts, 0.5), rtt_p90=self.pct(rtts, 0.9),
                      connect_p50=self.pct(connects, 0.5), connect_p90=self.pct(connects, 0.9))
        for agg in egress.values():
            agg["rtt_p50"] = self.pct(agg.pop("rtt"), 0.5)
        return {"minutes": minutes, "window": window, "series": series, "keys": keys, "egress": egress,
                "totals": dict(self.totals), "first_start": self.first_start}

    def save(self):
        if not self.path:
            return
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"totals": self.totals, "buckets": self.buckets, "first_start": self.first_start,
                           "extra": self.extra}, f, separators=(",", ":"))
            os.replace(tmp, self.path)
        except OSError as e:
            log(f"[satmux-server] could not save stats: {e}")


def exit_net(ip: str) -> str | None:
    """The network an exit address belongs to, coarse enough to name no device: /24 (IPv4) or /48."""
    try:
        return str(ipaddress.ip_network(f"{ip}/{24 if ':' not in ip else 48}", strict=False))
    except ValueError:
        return None


def great_circle_km(a, b) -> float:
    import math
    (la1, lo1), (la2, lo2) = [(math.radians(x), math.radians(y)) for x, y in (a, b)]
    h = math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2
    return 2 * 6371.0 * math.asin(min(1.0, math.sqrt(h)))


class Places:
    """Where the relay is, and where each client's traffic reaches the internet (its exit address, e.g.
    the satellite operator's ground station), plus how long the relay takes to reach that exit point.
    That "exit -> relay" time is paid on every round trip: it is what a better-placed relay saves.

    Locations come from an IP-location service (default ipinfo.io, no key; --geoip-url '' turns lookups
    off). The relay's own address and client exit addresses are sent to it, nothing else."""

    FIBER_MS_PER_KM = 0.014   # rough round trip over real fiber routes (~1.4 ms per 100 km of distance)
    REFRESH_S = 6 * 3600
    PROBE_REFRESH_S = 600

    def __init__(self, store: dict, url: str, private: bool = False, probe: bool = True):
        self.store = store                 # StatsRecorder.extra: persisted
        self.store.setdefault("places", {})
        self.url = url
        self.private = private
        self.probe = probe
        self.pending = set()

    def wanted(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return self.private or addr.is_global

    async def fetch_geo(self, ip: str = ""):
        if not self.url:
            return None
        url = self.url.replace("{ip}/", "").replace("{ip}", "") if not ip else self.url.replace("{ip}", ip)

        def get():
            req = urllib.request.Request(url, headers={"User-Agent": "satmux-relay", "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=6) as r:
                return json.loads(r.read(65536))
        try:
            d = await asyncio.get_running_loop().run_in_executor(None, get)
        except Exception as e:
            log(f"[satmux-server] location lookup failed: {e.__class__.__name__}")
            return None
        if not isinstance(d, dict):
            return None
        out = {k: str(d[k])[:120] for k in ("ip", "city", "region", "country", "org") if d.get(k)}
        try:
            lat, lon = (float(x) for x in str(d.get("loc", "")).split(",")[:2])
            out["loc"] = [round(lat, 3), round(lon, 3)]
        except ValueError:
            pass
        return out

    async def measure(self, ip: str):
        """Relay -> exit address round trip: TCP connect timing (an answer or a reset both count), else ping."""
        best = None
        for port in (443, 80):
            for _ in range(3):
                t0 = time.monotonic()
                try:
                    _r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=2.0)
                    w.close()
                except (ConnectionRefusedError, ConnectionResetError):
                    pass
                except (OSError, asyncio.TimeoutError):
                    break
                ms = (time.monotonic() - t0) * 1000.0
                best = ms if best is None else min(best, ms)
            if best is not None:
                return round(best, 1), "tcp"
        if shutil.which("ping"):
            try:
                proc = await asyncio.create_subprocess_exec(
                    "ping", "-n", "-q", "-c", "3", "-W", "2", ip,
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
                out, _ = await asyncio.wait_for(proc.communicate(), timeout=12)
                for line in out.decode(errors="replace").splitlines():
                    if "min/avg" in line:
                        return round(float(line.split("=")[1].split("/")[0]), 1), "ping"
            except Exception:
                pass
        return None, "no answer"

    def see(self, ip: str):
        if not self.wanted(ip) or ip in self.pending:
            return
        entry = self.store["places"].get(ip, {})
        now = time.time()
        geo_stale = self.url and now - entry.get("geo_ts", 0) > self.REFRESH_S
        probe_stale = self.probe and now - entry.get("probe_ts", 0) > self.PROBE_REFRESH_S
        if geo_stale or probe_stale:
            self.pending.add(ip)
            asyncio.ensure_future(self._refresh(ip, geo_stale, probe_stale))

    async def _refresh(self, ip, geo, probe):
        try:
            entry = dict(self.store["places"].get(ip, {}))
            if geo:
                g = await self.fetch_geo(ip)
                if g is not None:
                    entry["geo"], entry["geo_ts"] = g, time.time()
            if probe:
                entry["ground_ms"], entry["method"] = await self.measure(ip)
                entry["probe_ts"] = time.time()
            self.store["places"][ip] = entry
            if len(self.store["places"]) > 500:
                oldest = sorted(self.store["places"], key=lambda k: self.store["places"][k].get("probe_ts", 0))
                for k in oldest[:100]:
                    self.store["places"].pop(k, None)
        finally:
            self.pending.discard(ip)

    async def locate_relay(self):
        if self.url and time.time() - self.store.get("relay_ts", 0) > self.REFRESH_S:
            g = await self.fetch_geo("")
            if g is not None:
                self.store["relay"], self.store["relay_ts"] = g, time.time()

    def describe(self, egress: dict) -> dict:
        """Exit points seen in the window, joined with their location, distance and the placement verdict."""
        relay = self.store.get("relay")
        rows = []
        for ip, agg in egress.items():
            entry = self.store["places"].get(ip, {})
            row = {"ip": ip, **agg, "geo": entry.get("geo"), "ground_ms": entry.get("ground_ms"),
                   "method": entry.get("method") if entry.get("ground_ms") is not None else None}
            if relay and relay.get("loc") and row["geo"] and row["geo"].get("loc"):
                row["distance_km"] = round(great_circle_km(relay["loc"], row["geo"]["loc"]))
                if row["ground_ms"] is None:
                    row["ground_ms"] = round(row["distance_km"] * self.FIBER_MS_PER_KM, 1)
                    row["method"] = "distance estimate"
            g = row["ground_ms"]
            row["verdict"] = None if g is None else "good" if g < 25 else "fair" if g < 70 else "far"
            rows.append(row)
        rows.sort(key=lambda r: (r.get("last_seen", 0), r.get("carriers", 0)), reverse=True)
        return {"relay": relay, "exits": rows, "lookups": bool(self.url)}


# ======================== carrier ========================

class CarrierConn:
    def __init__(self, cid, reader, writer, is_server, tx_key=b"", rx_key=b"", version=V4_VERSION):
        self.cid = cid
        self.reader = reader
        self.writer = writer
        self.is_server = is_server
        self.version = version
        self.tx_key = tx_key   # v3 only
        self.rx_key = rx_key   # v3 only
        self.tx_seq = 0
        self.streams = {}
        self.next_sid = 1
        self.alive = True
        self.write_lock = asyncio.Lock()
        self.rtt_ms = 620.0
        self.rtt_measured = False
        self._load_bytes = 0.0
        self._load_ts = time.monotonic()
        self.inflight_opens = 0
        self.last_rx = time.monotonic()
        self.key_name = ""
        self.peer = ""
        self.session_key = None
        self.tun_session = None
        self.open_bucket = None
        self.on_tx = None
        self.tx_bytes = 0
        self.rx_bytes = 0
        self.started = time.time()

    def record_bytes(self, n: int):
        now = time.monotonic()
        dt = max(0.0, now - self._load_ts)
        if dt > 0:
            self._load_bytes *= (0.35 ** dt)
            self._load_ts = now
        self._load_bytes += n

    def current_load(self) -> float:
        dt = max(0.0, time.monotonic() - self._load_ts)
        return self._load_bytes * (0.35 ** dt)

    def buffered(self) -> int:
        try:
            return self.writer.transport.get_write_buffer_size()
        except Exception:
            return 0

    def pack_data(self, sid: int, data: bytes, encrypt: bool = False, level: int = 6) -> bytes:
        if encrypt and self.version == 3:
            comp = zlib.compress(data, level)
            self.tx_seq += 1
            enc = struct.pack("!Q", self.tx_seq) + xor_keystream(self.tx_key, self.tx_seq, comp)
            return frame(FT_DATA_ENC, sid, enc)
        if len(data) >= 128 and level > 0:
            comp = zlib.compress(data, level)
            if len(comp) + 8 < len(data):
                return frame(FT_DATA_ZLIB, sid, comp)
        return frame(FT_DATA_RAW, sid, data)

    def pack_fetch(self, sid: int, req: bytes) -> bytes:
        comp = zlib.compress(req, 6)
        if self.version == 3:
            self.tx_seq += 1
            comp = struct.pack("!Q", self.tx_seq) + xor_keystream(self.tx_key, self.tx_seq, comp)
        return frame(FT_FETCH, sid, comp)

    def unpack_enc(self, payload: bytes, limit: int = 1 << 20) -> bytes:
        if len(payload) < 8:
            raise ProtocolError("short encrypted frame")
        seq = struct.unpack("!Q", payload[:8])[0]
        return bounded_inflate(xor_keystream(self.rx_key, seq, payload[8:]), limit)

    def decode_data(self, ftype: int, payload: bytes, limit: int = 1 << 20) -> bytes:
        if ftype == FT_DATA_RAW:
            return payload
        if ftype == FT_DATA_ZLIB:
            return bounded_inflate(payload, limit)
        if ftype == FT_DATA_ENC and self.version == 3:
            return self.unpack_enc(payload, limit)
        raise ProtocolError(f"data frame type {ftype} not valid on carrier v{self.version}")

    async def send_raw(self, buf: bytes) -> bool:
        if not self.alive or self.writer.is_closing():
            self.alive = False
            return False
        try:
            self.record_bytes(len(buf))
            self.tx_bytes += len(buf)
            if self.on_tx:
                self.on_tx(self, len(buf))
            self.writer.write(buf)
            if self.buffered() > 262144:
                async with self.write_lock:
                    await self.writer.drain()
            return True
        except Exception:
            self.alive = False
            return False

    def send_nowait(self, buf: bytes) -> bool:
        if not self.alive or self.writer.is_closing():
            self.alive = False
            return False
        try:
            self.record_bytes(len(buf))
            self.tx_bytes += len(buf)
            if self.on_tx:
                self.on_tx(self, len(buf))
            self.writer.write(buf)
            return True
        except Exception:
            self.alive = False
            return False

    async def send_ctrl(self, ftype: int, sid: int, payload: bytes = b"") -> bool:
        return await self.send_raw(frame(ftype, sid, payload))

    async def read_frame(self):
        hdr = await self.reader.readexactly(HDR_LEN)
        ftype, sid, plen = struct.unpack(HDR_FMT, hdr)
        payload = await self.reader.readexactly(plen) if plen else b""
        self.last_rx = time.monotonic()
        self.rx_bytes += HDR_LEN + plen
        return ftype, sid, payload

    async def close_all(self):
        self.alive = False
        for _, st in list(self.streams.items()):
            st["closed"] = True
            w = st.get("writer")
            if w:
                try:
                    w.close()
                except Exception:
                    pass
        self.streams.clear()
        try:
            self.writer.close()
        except Exception:
            pass


# ======================== packet backends ========================

class LoopbackBackend:
    name = "loopback"

    def __init__(self, deliver):
        self.deliver = deliver

    def send(self, pkt: bytes):
        rep = loopback_reply(pkt)
        if rep:
            asyncio.get_running_loop().call_soon(self.deliver, rep)

    def close(self):
        pass


class LinuxTunBackend:
    name = "tun"
    TUNSETIFF = 0x400454CA
    IFF_TUN = 0x0001
    IFF_NO_PI = 0x1000

    def __init__(self, deliver, ifname: str, gateway, net, mtu: int, setup: bool, gateway_ports=()):
        self.deliver = deliver
        self.net = net
        self.write_errors = 0
        self.last_write_error = ""
        self.fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
        ifr = struct.pack("16sH", ifname.encode(), self.IFF_TUN | self.IFF_NO_PI)
        res = fcntl.ioctl(self.fd, self.TUNSETIFF, ifr)
        self.ifname = res[:16].rstrip(b"\x00").decode()
        if setup:
            self._setup(gateway, net, mtu, gateway_ports)
        asyncio.get_running_loop().add_reader(self.fd, self._on_readable)

    def _setup(self, gateway, net, mtu, gateway_ports=()):
        dev = self.ifname
        cmds = [
            ["ip", "addr", "replace", f"{gateway}/{net.prefixlen}", "dev", dev],
            ["ip", "link", "set", "dev", dev, "mtu", str(mtu), "up"],
        ]
        try:   # already on (containers often cannot write it): nothing to do
            with open("/proc/sys/net/ipv4/ip_forward", encoding="ascii") as f:
                forwarding = f.read().strip() == "1"
        except OSError:
            forwarding = False
        if not forwarding:
            cmds.append(["sysctl", "-qw", "net.ipv4.ip_forward=1"])
        for c in cmds:
            subprocess.run(c, check=True)
        ipt = shutil.which("iptables")
        if not ipt:
            log("[tun] iptables not found: set up NAT for", net, "yourself")
            return
        rules = [
            ["-t", "nat", "POSTROUTING", "-s", str(net), "!", "-o", dev, "-j", "MASQUERADE"],
            ["-t", "mangle", "FORWARD", "-i", dev, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN",
             "-j", "TCPMSS", "--clamp-mss-to-pmtu"],
            ["-t", "filter", "FORWARD", "-i", dev, "-j", "ACCEPT"],
            ["-t", "filter", "FORWARD", "-o", dev, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED",
             "-j", "ACCEPT"],
        ]
        for r in rules:
            table, chain, rest = r[1], r[2], r[3:]
            if subprocess.run([ipt, "-w", "-t", table, "-C", chain] + rest, capture_output=True).returncode:
                subprocess.run([ipt, "-w", "-t", table, "-A", chain] + rest, check=True)
        # Traffic from tunnel clients to the relay host itself (any of its addresses, also a cloud VM's
        # public one): only ping and the stats page. Inserted at the top so later host rules cannot
        # open more; the relay also filters in user space (Server.gateway_allowed).
        for rest in self.input_rules(dev, gateway_ports):
            if subprocess.run([ipt, "-w", "-C", "INPUT"] + rest, capture_output=True).returncode:
                subprocess.run([ipt, "-w", "-I", "INPUT", "1"] + rest, check=True)

    @staticmethod
    def input_rules(dev, gateway_ports=()):
        """In insertion order (each goes to the top): the DROP ends up last."""
        rules = [["-i", dev, "-j", "DROP"],
                 ["-i", dev, "-p", "icmp", "--icmp-type", "echo-request", "-j", "ACCEPT"]]
        rules += [["-i", dev, "-p", "tcp", "--dport", str(p), "-j", "ACCEPT"] for p in gateway_ports]
        return rules

    def _on_readable(self):
        for _ in range(64):
            try:
                pkt = os.read(self.fd, 65535)
            except (BlockingIOError, InterruptedError):
                return
            if not pkt:
                return
            self.deliver(pkt)

    def send(self, pkt: bytes):
        try:
            os.write(self.fd, pkt)
        except (BlockingIOError, InterruptedError, OSError) as e:
            self.write_errors += 1
            self.last_write_error = e.__class__.__name__ + (f" {e.errno}" if getattr(e, "errno", None) else "")

    def health(self) -> dict:
        """Can packets from tunnel clients actually reach the internet? Everything a client's traffic
        needs on this host, read without changing anything (the keyring-push report carries it, so a
        relay with no login can still be diagnosed)."""
        def read(path):
            try:
                with open(path, encoding="ascii") as f:
                    return f.read().strip()
            except OSError:
                return None

        def ok(cmd):
            try:
                return subprocess.run(cmd, capture_output=True, timeout=5).returncode == 0
            except (OSError, subprocess.TimeoutExpired):
                return None
        dev, net = self.ifname, str(self.net)
        ipt = shutil.which("iptables")
        out = {"dev": dev, "dev_state": read(f"/sys/class/net/{dev}/operstate"),
               "ip_forward": read("/proc/sys/net/ipv4/ip_forward"),
               "rp_filter": read(f"/proc/sys/net/ipv4/conf/{dev}/rp_filter"),
               "write_errors": self.write_errors, "last_write_error": self.last_write_error or None,
               "iptables": bool(ipt)}
        if ipt:
            out["nat_masquerade"] = ok([ipt, "-w", "-t", "nat", "-C", "POSTROUTING", "-s", net, "!", "-o", dev,
                                        "-j", "MASQUERADE"])
            out["forward_accept"] = ok([ipt, "-w", "-t", "filter", "-C", "FORWARD", "-i", dev, "-j", "ACCEPT"])
        nft = shutil.which("nft")
        if nft:
            try:
                rules = subprocess.run([nft, "list", "chain", "inet", "satmux_host", "forward"], capture_output=True,
                                       text=True, timeout=5)
                out["host_fw_forward"] = (f'iifname "{dev}" accept' in rules.stdout) if rules.returncode == 0 else None
            except (OSError, subprocess.TimeoutExpired):
                out["host_fw_forward"] = None
        return out

    def close(self):
        try:
            asyncio.get_running_loop().remove_reader(self.fd)
        except Exception:
            pass
        os.close(self.fd)


class TunSession:
    def __init__(self, key, ip):
        self.key = key
        self.ip = ip
        self.carriers = {}
        self.empty_since = None


# ======================== VPNs on this server ========================
# satmuxctl sends the WireGuard / AmneziaWG / OpenVPN profiles that run on this server with each push,
# signed on their own (satmux/vpns/1) like the regions document. The private keys stay in memory: they
# go to the WireGuard process over its control socket (OpenVPN: its config through a pipe, the
# username and password over its management socket) and nowhere else, and are dropped when a push no
# longer lists the VPN. Devices choose a VPN as their exit, or turn on one that reaches only some
# ranges, through the tunnel gateway (GET /vpn.json, POST /vpn/select). Routing: one table per device
# address holding the routes of its choice (the kernel picks the longest prefix), reached by an
# `ip rule from <device address>`; the existing NAT rule masquerades onto the VPN's own address.

VPNS_LABEL = b"satmux/vpns/1\n"
VPN_ID_RE = re.compile(r"^[a-z0-9]{1,16}$")
VPN_MAX = 16
VPN_TYPES = ("wireguard", "amneziawg", "openvpn")
VPN_AWG_INTS = ("jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4")
VPN_RULE_PRIORITY = 5200
VPN_TABLE_BASE = 1_000_000
VPN_HANDSHAKE_FRESH = 180   # WireGuard re-keys every 2 minutes on a live tunnel
VPN_FALLBACK_METRIC = "4096"   # under each VPN route: a blackhole, for when its interface goes away
# OpenVPN: the options a config may hold (satmuxctl.py OVPN_OPTIONS keeps only these), certificates
# inline only. Anything else (scripts, plugins, files, other management sockets) refuses the VPN.
OVPN_CONF_MAX = 32768
OVPN_CRED_MAX = 256
OVPN_OPTIONS = frozenset("""
client tls-client pull nobind float remote proto port rport lport bind resolv-retry remote-random
remote-random-hostname connect-retry connect-retry-max connect-timeout server-poll-timeout persist-key
persist-tun persist-remote-ip remote-cert-tls remote-cert-ku remote-cert-eku ns-cert-type verify-x509-name
peer-fingerprint cipher data-ciphers data-ciphers-fallback ncp-ciphers ncp-disable auth tls-version-min
tls-version-max tls-cipher tls-ciphersuites tls-groups ecdh-curve key-direction tls-timeout hand-window
reneg-sec reneg-bytes reneg-pkts tran-window replay-window mute-replay-warnings tls-exit comp-lzo compress
allow-compression comp-noadapt tun-mtu tun-mtu-extra link-mtu mssfix fragment mtu-disc sndbuf rcvbuf
txqueuelen fast-io ping ping-restart ping-exit ping-timer-rem keepalive inactive explicit-exit-notify
single-session auth-nocache auth-retry auth-user-pass push-peer-info route route-ipv6 route-gateway
route-metric route-nopull redirect-gateway redirect-private dhcp-option pull-filter topology ifconfig-nowarn
""".split())
OVPN_INLINE = frozenset({"ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "extra-certs", "pkcs12"})


def vpns_push_message(doc: dict) -> bytes:
    """The bytes the VPN list signs: label + canonical JSON of relay, serial, vpns."""
    body = {"relay": doc["relay"], "serial": doc["serial"], "vpns": doc["vpns"]}
    return VPNS_LABEL + json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def wg_key_hex(b64: str) -> str:
    """A WireGuard key (base64 of 32 bytes) in the hex the control socket takes."""
    import base64
    raw = base64.b64decode(str(b64), validate=True)
    if len(raw) != 32:
        raise ValueError("key is not 32 bytes")
    return raw.hex()


def ovpn_check(config: str):
    """Refuses an OpenVPN config with anything but the options on the list (ValueError): no scripts,
    plugins, files or other devices. Names are checked as written (OpenVPN would read a quoted name)."""
    if not isinstance(config, str) or not config or len(config) > OVPN_CONF_MAX or "\0" in config:
        raise ValueError("bad openvpn config")
    block = None
    for raw in config.split("\n"):
        line = raw.strip()
        if block is not None:
            if line == f"</{block}>":
                block = None
            elif line.startswith("<"):
                raise ValueError("bad openvpn block")
            continue
        if not line or line[0] in "#;":
            continue
        m = re.fullmatch(r"<([a-z0-9-]+)>", line)
        if m:
            if m.group(1) not in OVPN_INLINE:
                raise ValueError(f"openvpn block not allowed: {m.group(1)[:20]}")
            block = m.group(1)
            continue
        name = line.split(None, 1)[0]
        if not re.fullmatch(r"[a-z][a-z0-9-]*", name) or name not in OVPN_OPTIONS:
            raise ValueError(f"openvpn option not allowed: {name[:20]}")
        if name == "auth-user-pass" and line != name:
            raise ValueError("openvpn auth-user-pass takes no file")
    if block is not None:
        raise ValueError("openvpn block not closed")


def parse_vpn(v: dict) -> dict:
    """Checks one VPN from a push and returns it normalised (ValueError when it is not usable)."""
    if not isinstance(v, dict) or not VPN_ID_RE.match(str(v.get("id", ""))):
        raise ValueError("bad id")
    if v.get("type") not in VPN_TYPES:
        raise ValueError("bad type")
    i, p = v.get("interface"), v.get("peer")
    if not isinstance(i, dict) or not isinstance(p, dict):
        raise ValueError("bad fields")
    if v["type"] == "openvpn":
        return parse_openvpn(v, i, p)
    wg_key_hex(i.get("private_key", ""))
    wg_key_hex(p.get("public_key", ""))
    if p.get("preshared_key"):
        wg_key_hex(p["preshared_key"])
    host, _, port = str(p.get("endpoint", "")).rpartition(":")
    if not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError("bad endpoint")
    allowed = [ipaddress.ip_network(c, strict=False) for c in p.get("allowed_ips") or []]
    addrs = [ipaddress.ip_interface(a) for a in i.get("addresses") or []]
    if not allowed or not any(a.version == 4 for a in addrs):
        raise ValueError("needs allowed ranges and an IPv4 address")
    awg = {k: int(x) for k, x in (i.get("awg") or {}).items() if k in VPN_AWG_INTS}
    keepalive, mtu = p.get("keepalive"), i.get("mtu")
    return {"id": v["id"], "label": str(v.get("label") or v["id"])[:40], "type": v["type"],
            "devices": [d for d in v.get("devices") or [] if isinstance(d, str)],
            "interface": {"private_key": i["private_key"], "addresses": [str(a) for a in addrs],
                          "dns": [str(ipaddress.ip_address(d)) for d in i.get("dns") or []],
                          "domains": [d.lower().strip(".") for d in i.get("domains") or [] if isinstance(d, str)],
                          "mtu": mtu if isinstance(mtu, int) and 1280 <= mtu <= 9000 else 1420, "awg": awg},
            "peer": {"public_key": p["public_key"], "preshared_key": p.get("preshared_key") or None,
                     "endpoint": f"{host}:{int(port)}", "allowed_ips": [str(n) for n in allowed],
                     "keepalive": keepalive if isinstance(keepalive, int) and 0 <= keepalive <= 65535 else 25}}


def parse_openvpn(v: dict, i: dict, p: dict) -> dict:
    o = v.get("openvpn")
    if not isinstance(o, dict):
        raise ValueError("bad fields")
    ovpn_check(o.get("config"))
    creds = {}
    for k in ("username", "password"):
        x = o.get(k)
        if x is not None and (not isinstance(x, str) or len(x) > OVPN_CRED_MAX or any(c in x for c in "\r\n\0")):
            raise ValueError(f"bad {k}")
        creds[k] = x or None
    host, _, port = str(p.get("endpoint", "")).rpartition(":")
    if not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError("bad endpoint")
    allowed = [ipaddress.ip_network(c, strict=False) for c in p.get("allowed_ips") or []]
    return {"id": v["id"], "label": str(v.get("label") or v["id"])[:40], "type": "openvpn",
            "devices": [d for d in v.get("devices") or [] if isinstance(d, str)],
            "interface": {"dns": [str(ipaddress.ip_address(d)) for d in i.get("dns") or []],
                          "domains": [d.lower().strip(".") for d in i.get("domains") or [] if isinstance(d, str)]},
            "peer": {"endpoint": f"{host}:{int(port)}", "allowed_ips": [str(n) for n in allowed]},
            "openvpn": {"config": o["config"], **creds}}


def vpn_all_cidrs(v: dict) -> list:
    """Every range a VPN reaches: its profile's, and for OpenVPN the routes its server pushed."""
    learned = (v.get("learned") or {}).get("routes") or []
    return list(dict.fromkeys(list(v["peer"]["allowed_ips"]) + list(learned)))


def vpn_learned_list(v: dict, key: str) -> list:
    """The VPN's DNS servers or domains: its profile's, and for OpenVPN those its server pushed."""
    return list(dict.fromkeys(list(v["interface"][key]) + list((v.get("learned") or {}).get(key) or [])))


def vpn_is_exit(v: dict) -> bool:
    """A VPN that reaches everything (0.0.0.0/0 or ::/0) is offered as an exit; any other never is."""
    return any(ipaddress.ip_network(c).prefixlen == 0 for c in vpn_all_cidrs(v))


def vpn_cidrs(v: dict) -> list:
    """The IPv4 ranges a VPN reaches (the relay is IPv4-only)."""
    return [n for n in (ipaddress.ip_network(c) for c in vpn_all_cidrs(v)) if n.version == 4]


def vpn_routes(vpns: dict, exit_id, on_ids) -> list:
    """One device's routes for its choice, as [(network, vpn id)], longest prefix first. A range two
    VPNs both reach goes to the one listed first (satmuxctl's order); vpn_overlaps names it."""
    seen, out = set(), []
    for vid, v in vpns.items():
        if vid != exit_id and vid not in (on_ids or ()):
            continue
        for net in vpn_cidrs(v):
            if net not in seen:
                seen.add(net)
                out.append((net, vid))
    out.sort(key=lambda r: -r[0].prefixlen)   # stable: on equal prefixes the earlier VPN stays first
    return out


def vpn_lookup(routes: list, dst) -> str | None:
    """The VPN a destination goes to (longest prefix match), or None for the usual way out."""
    dst = ipaddress.ip_address(dst)
    for net, vid in routes:
        if dst in net:
            return vid
    return None


def vpn_overlaps(vpns) -> list:
    """Pairs of VPNs whose ranges overlap, [(id a, id b, range a, range b)]. Exits (0.0.0.0/0) are
    left out: they overlap everything by design."""
    items = [(v["id"], n) for v in vpns for n in (ipaddress.ip_network(c) for c in vpn_all_cidrs(v)) if n.prefixlen]
    out = []
    for x, (a, na) in enumerate(items):
        for b, nb in items[x + 1:]:
            if a != b and na.version == nb.version and na.overlaps(nb):
                out.append((a, b, str(na), str(nb)))
    return out


def wg_uapi_set(v: dict, endpoint: str) -> str:
    """The WireGuard control-socket ("UAPI") request that configures one VPN. AmneziaWG's parameters
    go over the same socket (amneziawg-go). `endpoint` is the resolved ip:port."""
    i, p = v["interface"], v["peer"]
    lines = ["set=1", f"private_key={wg_key_hex(i['private_key'])}", "replace_peers=true"]
    if v["type"] == "amneziawg":
        lines += [f"{k}={i['awg'][k]}" for k in VPN_AWG_INTS if k in i["awg"]]
    lines.append(f"public_key={wg_key_hex(p['public_key'])}")
    if p.get("preshared_key"):
        lines.append(f"preshared_key={wg_key_hex(p['preshared_key'])}")
    lines += [f"endpoint={endpoint}", f"persistent_keepalive_interval={p['keepalive']}", "replace_allowed_ips=true"]
    lines += [f"allowed_ip={c}" for c in p["allowed_ips"]]
    return "\n".join(lines) + "\n\n"


def resolve_endpoint(endpoint: str) -> str:
    """"vpn.example.com:51820" -> "198.51.100.7:51820" (IPv4 first; the control socket wants an address)."""
    host, _, port = endpoint.rpartition(":")
    infos = socket.getaddrinfo(host.strip("[]"), int(port), type=socket.SOCK_DGRAM)
    infos.sort(key=lambda a: a[0] != socket.AF_INET)
    ip = infos[0][4][0]
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


class WgGoLink:
    """One VPN as a userspace WireGuard process (wireguard-go, or amneziawg-go for AmneziaWG) with its
    own TUN interface: no kernel module needed. The key goes over the process's control socket only."""
    SOCK_DIRS = ("/var/run/wireguard", "/var/run/amneziawg")

    def __init__(self, v: dict, ifname: str, wg_go: str = "wireguard-go", awg_go: str = "amneziawg-go"):
        self.v, self.ifname, self.proc = v, ifname, None
        names = [awg_go] if v["type"] == "amneziawg" else [wg_go, awg_go]
        self.binary = next((shutil.which(n) for n in names if shutil.which(n)), None)
        if not self.binary:
            raise RuntimeError(f"{os.path.basename(names[0])} is not installed")

    def _sock(self) -> str | None:
        for d in self.SOCK_DIRS:
            path = os.path.join(d, self.ifname + ".sock")
            if os.path.exists(path):
                return path
        return None

    def _uapi(self, request: str, timeout: float = 3.0) -> str:
        path = self._sock()
        if not path:
            raise RuntimeError("control socket missing")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(path)
            s.sendall(request.encode())
            out = b""
            while not out.endswith(b"\n\n"):
                chunk = s.recv(65536)
                if not chunk:
                    break
                out += chunk
        return out.decode(errors="replace")

    def up(self):
        env = dict(os.environ, WG_PROCESS_FOREGROUND="1")
        self.proc = subprocess.Popen([self.binary, "-f", self.ifname], env=env, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 5
        while not self._sock():
            if self.proc.poll() is not None or time.monotonic() > deadline:
                self.down()
                raise RuntimeError(f"{os.path.basename(self.binary)} did not start")
            time.sleep(0.05)
        try:
            answer = self._uapi(wg_uapi_set(self.v, resolve_endpoint(self.v["peer"]["endpoint"])))
        except OSError as e:
            self.down()
            raise RuntimeError(f"endpoint not reached: {e}") from None
        if "errno=0" not in answer:
            self.down()
            raise RuntimeError("configuration refused")
        cmds = [["ip", "addr", "replace", a, "dev", self.ifname] for a in self.v["interface"]["addresses"]
                if ipaddress.ip_interface(a).version == 4]
        cmds += [["ip", "link", "set", "dev", self.ifname, "mtu", str(self.v["interface"]["mtu"]), "up"],
                 # replies come back on this interface from anywhere: loose reverse-path check
                 ["sysctl", "-qw", f"net.ipv4.conf.{self.ifname}.rp_filter=2"]]
        for c in cmds:
            r = subprocess.run(c, capture_output=True, text=True)
            if r.returncode:
                self.down()
                raise RuntimeError(f"{' '.join(c[:3])} failed: {r.stderr.strip()[:120]}")

    def status(self) -> dict:
        if self.proc is None or self.proc.poll() is not None:
            return {"state": "error", "error": "WireGuard process ended"}
        try:
            got = dict(line.split("=", 1) for line in self._uapi("get=1\n\n", 1.0).splitlines() if "=" in line)
        except (OSError, RuntimeError) as e:
            return {"state": "error", "error": str(e)}
        hs = int(got.get("last_handshake_time_sec", "0") or 0)
        return {"state": "up" if hs and time.time() - hs < VPN_HANDSHAKE_FRESH else "connecting",
                "handshake": hs or None, "rx": int(got.get("rx_bytes", 0) or 0), "tx": int(got.get("tx_bytes", 0) or 0)}

    def down(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()   # the TUN interface goes with the process
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None


def ovpn_mgmt_quote(value: str) -> str:
    """A value for the OpenVPN management interface: double quotes, backslash escapes."""
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def ovpn_pushed(env: dict, redirect: bool) -> dict:
    """What an OpenVPN server set at connect time, from the management interface's UPDOWN:UP env: the
    IPv4 routes through the VPN (net_gateway ones are exceptions: left out), 0.0.0.0/0 when it
    redirected the gateway, and its DNS servers and domains."""
    routes, dns, domains = [], [], []
    net_gw = env.get("route_net_gateway")
    n = 1
    while f"route_network_{n}" in env:
        net, mask = env[f"route_network_{n}"], env.get(f"route_netmask_{n}", "255.255.255.255")
        gw = env.get(f"route_gateway_{n}")
        n += 1
        if gw and net_gw and gw == net_gw:
            continue
        try:
            routes.append(str(ipaddress.ip_network(f"{net}/{mask}", strict=False)))
        except ValueError:
            continue
    if redirect:
        routes.append("0.0.0.0/0")
    n = 1
    while f"foreign_option_{n}" in env:
        words = env[f"foreign_option_{n}"].split()
        n += 1
        if len(words) != 3 or words[0] != "dhcp-option":
            continue
        if words[1] == "DNS":
            try:
                dns.append(str(ipaddress.ip_address(words[2])))
            except ValueError:
                pass
        elif words[1] in ("DOMAIN", "DOMAIN-SEARCH", "ADAPTER_DOMAIN_SUFFIX"):
            domains.append(words[2].strip(".").lower())
    return {"routes": list(dict.fromkeys(routes))[:64], "dns": list(dict.fromkeys(dns))[:8],
            "domains": list(dict.fromkeys(domains))[:8]}


class OpenVpnLink:
    """One VPN as an `openvpn` process with its own TUN interface. The config reaches it through a pipe
    (--config /dev/fd/N) and the username and password over its management socket when it asks: none
    of it is written to disk. It sets its interface's address and MTU; the routes are ours
    (--route-noexec): those it would add come back over the management socket as the VPN's reaches."""

    def __init__(self, v: dict, ifname: str, binary: str = "openvpn"):
        import collections
        self.v, self.ifname, self.proc, self.sock, self.dir = v, ifname, None, None, None
        self.binary = shutil.which(binary)
        if not self.binary:
            raise RuntimeError(f"{os.path.basename(binary)} is not installed")
        self.lock = threading.Lock()
        self.state, self.connected_at, self.rx, self.tx = "connecting", None, 0, 0
        self.error, self.ready, self.pushed, self.redirect = None, False, None, False
        self.tail = collections.deque(maxlen=20)   # its output, for why it did not start

    def _drain(self, out):
        for raw in iter(out.readline, b""):
            self.tail.append(raw.decode(errors="replace").strip())
        out.close()

    def up(self):
        import tempfile
        r, w = os.pipe()
        try:
            os.write(w, self.v["openvpn"]["config"].encode())   # fits the pipe's 64 KiB (OVPN_CONF_MAX)
        finally:
            os.close(w)
        try:
            self.dir = tempfile.mkdtemp(prefix="smxovpn-")   # 0700; holds the management socket only
            sock = os.path.join(self.dir, "m")
            cmd = [self.binary, "--config", f"/dev/fd/{r}", "--dev", self.ifname, "--dev-type", "tun",
                   "--persist-tun", "--route-noexec", "--script-security", "1", "--auth-nocache",
                   "--management", sock, "unix", "--management-hold", "--management-query-passwords",
                   "--management-up-down", "--verb", "3"]
            self.proc = subprocess.Popen(cmd, pass_fds=(r,), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                         stderr=subprocess.STDOUT)
        finally:
            os.close(r)
        threading.Thread(target=self._drain, args=(self.proc.stdout,), daemon=True).start()
        deadline = time.monotonic() + 5
        while not os.path.exists(sock):
            if self.proc.poll() is not None or time.monotonic() > deadline:
                time.sleep(0.1)
                why = next((t.split("Options error:", 1)[1].strip() for t in reversed(self.tail)
                            if "Options error:" in t), "")
                self.down()
                raise RuntimeError(f"openvpn: {why[:150]}" if why else "openvpn did not start")
            time.sleep(0.05)
        try:
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.connect(sock)
            self.sock.sendall(b"state on\nbytecount 5\nlog on\nhold release\n")
        except OSError as e:
            self.down()
            raise RuntimeError(f"openvpn management: {e}") from None
        threading.Thread(target=self._read, args=(self.sock,), daemon=True).start()

    def _send(self, text: str):
        sock = self.sock
        if sock is not None:
            try:
                sock.sendall(text.encode())
            except OSError:
                pass

    def _read(self, sock):
        buf, env = b"", None
        while True:
            try:
                chunk = sock.recv(65536)
            except OSError:
                return
            if not chunk:
                return
            buf += chunk
            while b"\n" in buf:
                raw, buf = buf.split(b"\n", 1)
                env = self.line(raw.decode(errors="replace").rstrip("\r"), env)

    def line(self, line: str, env):
        """One line from the management socket; returns the UPDOWN env being collected (or None)."""
        if line.startswith(">UPDOWN:ENV,"):
            if env is None:
                return None
            k, _, val = line[len(">UPDOWN:ENV,"):].partition("=")
            if k == "END":
                self.went_up(env)
                return None
            env[k] = val
            return env
        if line == ">UPDOWN:UP":
            return {}
        if line.startswith(">HOLD:"):
            self._send("hold release\n")   # after every restart too
        elif line.startswith(">PASSWORD:Need 'Auth'"):
            o = self.v["openvpn"]
            if o.get("username") and o.get("password"):
                self._send(f'username "Auth" {ovpn_mgmt_quote(o["username"])}\n'
                           f'password "Auth" {ovpn_mgmt_quote(o["password"])}\n')
            else:
                self.error = "Username and password needed."
                self._send("signal SIGTERM\n")
        elif line.startswith(">PASSWORD:Need "):
            self.error = "Key password needed."
            self._send("signal SIGTERM\n")
        elif line.startswith(">PASSWORD:Verification Failed"):
            self.error = "Username or password not accepted."
        elif line.startswith(">STATE:"):
            f = line[len(">STATE:"):].split(",")
            with self.lock:
                if len(f) > 1 and f[1] == "CONNECTED":
                    self.state, self.error = "up", None
                    self.connected_at = int(f[0]) if f[0].isdigit() else int(time.time())
                else:
                    self.state, self.connected_at = "connecting", None
                    if len(f) > 1 and f[1] == "GET_CONFIG":
                        self.redirect = False   # a new push follows
        elif line.startswith(">BYTECOUNT:"):
            f = line[len(">BYTECOUNT:"):].split(",")
            if len(f) == 2 and f[0].isdigit() and f[1].isdigit():
                self.rx, self.tx = int(f[0]), int(f[1])
        elif line.startswith(">LOG:"):
            f = line[len(">LOG:"):].split(",", 2)
            msg = f[2] if len(f) == 3 else ""
            if "PUSH_REPLY" in msg and any(o.strip().startswith("redirect-gateway") for o in msg.split(",")):
                self.redirect = True
            elif "AUTH_FAILED" in msg:
                self.error = "Username or password not accepted."
            elif len(f) == 3 and f[1] == "F":
                self.error = msg.strip()[:150]
        return None

    def went_up(self, env: dict):
        pushed = ovpn_pushed(env, self.redirect)
        # replies come back on this interface from anywhere: loose reverse-path check
        try:
            with open(f"/proc/sys/net/ipv4/conf/{self.ifname}/rp_filter", "w") as f:
                f.write("2")
        except OSError:
            pass
        with self.lock:
            self.pushed, self.ready = pushed, True

    def status(self) -> dict:
        if self.proc is None or self.proc.poll() is not None:
            return {"state": "error", "error": self.error or "OpenVPN process ended"}
        with self.lock:
            return {"state": self.state, "handshake": self.connected_at, "rx": self.rx, "tx": self.tx,
                    "pushed": self.pushed, "ready": self.ready}

    def down(self):
        sock, self.sock = self.sock, None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
                sock.close()
            except OSError:
                pass
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()   # the TUN interface goes with the process
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None
        if self.dir:
            shutil.rmtree(self.dir, ignore_errors=True)
            self.dir = None


class TestLink:
    """--vpn-backend test: a VPN that is "up" without any process, interface or route (for tests)."""

    def __init__(self, v: dict, ifname: str, **_):
        self.v, self.ifname, self.since = v, ifname, int(time.time())

    def up(self):
        pass

    def status(self) -> dict:
        st = {"state": "up", "handshake": self.since, "rx": 0, "tx": 0}
        if self.v["type"] == "openvpn":   # what its `#satmux-test-push` comments name counts as pushed
            env, redirect, n, m = {}, False, 0, 0
            for line in self.v["openvpn"]["config"].splitlines():
                w = line.split()
                if w[:1] != ["#satmux-test-push"]:
                    continue
                if w[1:2] == ["route"] and len(w) >= 4:
                    n += 1
                    env.update({f"route_network_{n}": w[2], f"route_netmask_{n}": w[3]})
                elif w[1:2] == ["redirect-gateway"]:
                    redirect = True
                elif w[1:2] == ["dhcp-option"]:
                    m += 1
                    env[f"foreign_option_{m}"] = " ".join(w[1:])
            st.update(pushed=ovpn_pushed(env, redirect), ready=True)
        return st

    def down(self):
        pass


class VpnManager:
    """The VPNs that run on this server (in memory only), each device's choice, and the kernel routes
    that carry it out. `make_link(vpn, ifname)` returns a link to bring up; `run(cmd)` runs an `ip`
    command, or is None when this relay does not set up routing (loopback backend, --no-tun-setup)."""

    def __init__(self, make_link, run=None, tun_net=None, unavailable: str = ""):
        self.make_link, self.run, self.tun_net, self.unavailable = make_link, run, tun_net, unavailable
        self.vpns = {}      # id -> VPN (with its keys), in the order satmuxctl lists them
        self.links = {}     # id -> running link
        self.errors = {}    # id -> why it is not running
        self.choice = {}    # device -> {"exit": id or None, "on": [ids]}
        self.routes = {}    # device -> vpn_routes() of its choice
        self.applied = {}   # device address -> the routes installed for it
        self.applied_nets = {}   # device address -> the same as [(network, vpn id)], for installed()
        self.status_cached = {}
        self.ready = {}     # id -> whether its interface is there (OpenVPN: only once it connected)
        self.changed = False   # set when what a VPN reaches or its readiness changed: routes go in again
        self.sync_gen = 0
        self.lock = threading.RLock()

    # --- the push
    def configure(self, items) -> bool:
        """Brings the running VPNs in line with a push (blocking: run it off the event loop). Returns
        True when anything changed."""
        want = {}
        for raw in (items or [])[:VPN_MAX]:
            try:
                v = parse_vpn(raw)
            except (ValueError, TypeError, KeyError, AttributeError) as e:
                log(f"[satmux-server] VPN refused: {e}")
                continue
            want[v["id"]] = v
        with self.lock:
            def pushed(v):   # what satmuxctl sent, without what this server learned since
                return {k: x for k, x in v.items() if k != "learned"}
            if want == {vid: pushed(v) for vid, v in self.vpns.items()}:
                return False
            def conn(v):   # what the tunnel itself depends on; a new label or device list keeps it up
                return v and (v["type"], v["interface"], v["peer"], v.get("openvpn"))
            for vid in list(self.vpns):
                if conn(want.get(vid)) != conn(self.vpns[vid]):
                    link = self.links.pop(vid, None)
                    if link is not None:
                        link.down()
                    self.errors.pop(vid, None)
                    self.ready.pop(vid, None)
                elif self.vpns[vid].get("learned"):
                    want[vid]["learned"] = self.vpns[vid]["learned"]   # same tunnel: what it pushed still holds
            self.vpns = want   # removed VPNs (and their keys) are dropped here
            for vid, v in want.items():
                if vid not in self.links and vid not in self.errors:
                    self._start(vid, v)
            for device in list(self.choice):
                self._set_choice(device, self.choice[device]["exit"], self.choice[device]["on"])
            return True

    def _start(self, vid: str, v: dict):
        if self.unavailable:
            self.errors[vid] = self.unavailable
            return
        v.pop("learned", None)   # a new tunnel: its server pushes again
        self.ready.pop(vid, None)
        try:
            link = self.make_link(v, "smxv" + vid[:8])
            link.up()
            self.links[vid] = link
            self.errors.pop(vid, None)
            log(f"[satmux-server] VPN {v['label']} up")
        except Exception as e:
            self.errors[vid] = str(e)[:200]
            log(f"[satmux-server] VPN {v['label']} not started: {self.errors[vid]}")

    def retry(self) -> bool:
        """Starts again the VPNs that failed or whose process ended (housekeeping, every minute).
        Returns True when one came up."""
        if self.unavailable:
            return False
        with self.lock:
            started = False
            for vid, v in self.vpns.items():
                link = self.links.get(vid)
                if link is not None:
                    if link.status().get("state") != "error":
                        continue
                    link.down()
                    self.links.pop(vid)
                self._start(vid, v)
                started = started or vid in self.links
            return started

    def close(self):
        with self.lock:
            if self.run is not None:
                for ip in list(self.applied):
                    self._clear(ip)
            for link in self.links.values():
                link.down()
            self.links, self.vpns, self.errors, self.choice, self.routes, self.ready = {}, {}, {}, {}, {}, {}

    # --- devices
    def allowed(self, device) -> list:
        return [v for v in self.vpns.values() if device and device in v["devices"]]

    def _set_choice(self, device, exit_id, on_ids):
        mine = {v["id"]: v for v in self.allowed(device)}
        exit_id = exit_id if exit_id in mine and vpn_is_exit(mine[exit_id]) else None
        on_ids = [i for i in dict.fromkeys(on_ids) if i in mine and not vpn_is_exit(mine[i])]
        if exit_id is None and not on_ids:
            self.choice.pop(device, None)
            self.routes.pop(device, None)
            return
        self.choice[device] = {"exit": exit_id, "on": on_ids}
        self.routes[device] = vpn_routes(self.vpns, exit_id, on_ids)

    def select(self, device, body: bytes) -> tuple:
        """POST /vpn/select {"exit": id or null, "on": [ids]}; a field left out stays as it is."""
        if not device:
            return "403 Forbidden", {"error": "only through the tunnel"}
        try:
            req = json.loads(body or b"{}")
            if not isinstance(req, dict):
                raise ValueError
        except ValueError:
            return "400 Bad Request", {"error": "not JSON"}
        with self.lock:
            mine = {v["id"]: v for v in self.allowed(device)}
            cur = self.choice.get(device, {"exit": None, "on": []})
            exit_id, on_ids = req.get("exit", cur["exit"]), req.get("on", cur["on"])
            if exit_id is not None and (exit_id not in mine or not vpn_is_exit(mine[exit_id])):
                return "400 Bad Request", {"error": "not an exit for this device"}
            if not isinstance(on_ids, list) or any(i not in mine or vpn_is_exit(mine[i]) for i in on_ids):
                return "400 Bad Request", {"error": "unknown VPN"}
            self._set_choice(device, exit_id, on_ids)
            return "200 OK", self.device_doc(device)

    def device_doc(self, device) -> dict:
        """GET /vpn.json: the VPNs this device may use here (never a key), its choice and overlaps."""
        with self.lock:
            mine = self.allowed(device)
            choice = self.choice.get(device, {"exit": None, "on": []})
            chosen = [v for v in mine if v["id"] == choice["exit"] or v["id"] in choice["on"]]
            return {"vpns": [{"id": v["id"], "label": v["label"], "exit": vpn_is_exit(v),
                              "cidrs": vpn_all_cidrs(v), "dns": vpn_learned_list(v, "dns"),
                              "domains": vpn_learned_list(v, "domains"),
                              "state": (self.status_cached.get(v["id"]) or {}).get(
                                  "state", "error" if v["id"] in self.errors else "connecting")} for v in mine],
                    "exit": choice["exit"], "on": choice["on"],
                    "overlaps": [{"a": a, "b": b, "cidr_a": x, "cidr_b": y} for a, b, x, y in vpn_overlaps(chosen)]}

    def lookup(self, device, dst) -> str | None:
        """Where a destination goes for a device by its current choice."""
        routes = self.routes.get(device)
        return vpn_lookup(routes, dst) if routes else None

    def installed(self, ip: str, dst) -> str | None:
        """The same by the routes installed in the kernel for this device address (no lock: called per
        packet). Only these may widen the egress policy, so nothing private leaks out the usual way
        before the routes are in place."""
        routes = self.applied_nets.get(ip)
        return vpn_lookup(routes, dst) if routes else None

    def report(self) -> dict:
        """The push report's "vpns": the last status per VPN (no blocking)."""
        out = {}
        for vid in list(self.vpns):
            st = self.status_cached.get(vid)
            if vid in self.errors:
                st = {"state": "error", "error": self.errors[vid]}
            out[vid] = st or {"state": "connecting", "handshake_age": None}
        return out

    # --- status, for the push report
    def status(self) -> dict:
        """id -> {state: up | connecting | error, handshake_age, rx, tx, error} (blocking). OpenVPN
        also: the routes, DNS servers and domains its server pushed (routes, dns, domains), and for
        OpenVPN handshake_age counts from when it connected. When what a VPN reaches or whether its
        interface is there changed, the devices' routes are worked out again and `changed` is set."""
        with self.lock:
            out, now, moved = {}, time.time(), False
            for vid, v in self.vpns.items():
                link = self.links.get(vid)
                if link is None:
                    out[vid] = {"state": "error", "error": self.errors.get(vid, "not running")}
                    continue
                s = dict(link.status())
                hs = s.pop("handshake", None)
                pushed, ready = s.pop("pushed", None), s.pop("ready", True)
                s["handshake_age"] = max(0, int(now - hs)) if hs else None
                if s.get("state") == "error":
                    ready = False
                if pushed and pushed != v.get("learned"):
                    v["learned"], moved = pushed, True
                if ready != self.ready.get(vid, True):
                    self.ready[vid], moved = ready, True
                if v.get("learned") and v["type"] == "openvpn":
                    s.update({k: v["learned"][k] for k in ("routes", "dns", "domains")})
                out[vid] = s
            self.status_cached = out
            if moved:
                for device, c in self.choice.items():   # kept as chosen: a VPN may reach more now
                    self.routes[device] = vpn_routes(self.vpns, c["exit"], c["on"])
                self.changed = True
            return out

    def take_changed(self) -> bool:
        with self.lock:
            changed, self.changed = self.changed, False
            return changed

    # --- kernel routes, per device address
    def table(self, ip: str) -> int:
        return VPN_TABLE_BASE + int(ipaddress.ip_address(ip)) - int(self.tun_net.network_address)

    def sync_sessions(self, sessions: dict, gen: int):
        """Installs each device address's routes (sessions: address -> device). Blocking; a snapshot
        older than one already applied is skipped."""
        if self.run is None:
            return
        with self.lock:
            if gen < self.sync_gen:
                return
            self.sync_gen = gen
            want = {ip: tuple((str(n), vid) for n, vid in self.routes.get(dev, [])) for ip, dev in sessions.items()}
            want = {ip: r for ip, r in want.items() if r}
            for ip in list(self.applied):
                if ip not in want:
                    self._clear(ip)
            for ip, routes in want.items():
                if self.applied.get(ip) != routes:
                    self._install(ip, routes)

    def _up(self, vid) -> bool:
        return vid in self.links and self.ready.get(vid, True)

    def _install(self, ip: str, routes):
        t = str(self.table(ip))
        self.run(["ip", "route", "flush", "table", t])
        for net, vid in routes:
            # A VPN that is not running (or whose interface went away) drops its traffic rather than
            # letting it out the usual way: a blackhole under each route.
            self.run(["ip", "route", "replace", "blackhole", net, "table", t, "metric", VPN_FALLBACK_METRIC])
            if self._up(vid):
                self.run(["ip", "route", "replace", net, "dev", self.links[vid].ifname, "table", t])
        self.run(["ip", "route", "replace", "throw", str(self.tun_net), "table", t])
        self.run(["ip", "rule", "del", "from", f"{ip}/32", "lookup", t])
        self.run(["ip", "rule", "add", "from", f"{ip}/32", "lookup", t, "priority", str(VPN_RULE_PRIORITY)])
        # a blackholed VPN is installed again once it runs
        self.applied[ip] = routes if all(self._up(vid) for _, vid in routes) else ("pending",)
        self.applied_nets[ip] = [(ipaddress.ip_network(n), vid) for n, vid in routes]

    def _clear(self, ip: str):
        t = str(self.table(ip))
        self.run(["ip", "rule", "del", "from", f"{ip}/32", "lookup", t])
        self.run(["ip", "route", "flush", "table", t])
        self.applied.pop(ip, None)
        self.applied_nets.pop(ip, None)


def run_quiet(cmd) -> int:
    return subprocess.run(cmd, capture_output=True).returncode


# ======================== SERVER ========================

class Server:
    def __init__(self, args, keyring: Keyring):
        self.args = args
        self.keyring = keyring
        self.metrics = Metrics()
        self.admin_nets = []
        self.regions_doc = None    # from satmuxctl (signed), for devices
        self.region_wants = []     # device wishes (start a region, choose regions) for satmuxctl
        self.pair_codes = set()    # pairing codes satmuxctl has open (from its last push)
        self.pair_codes_at = 0.0
        self.pair_pending = {}     # (code, address) -> pairing request, for satmuxctl
        self.pair_bucket = TokenBucket(1.0, 10.0)
        self.key_seen = {}         # key name -> when a carrier with that key was last open (epoch s)
        self.admin_serial = 0
        self.admin_serial_path = ""
        if getattr(args, "admin_pubkey", ""):
            if not (args.admin_from and args.relay_name and args.keyring):
                raise ValueError("--admin-pubkey needs --admin-from, --relay-name and --keyring")
            if not os.path.exists(args.admin_pubkey):
                raise ValueError(f"--admin-pubkey {args.admin_pubkey} not found")
            self.admin_nets = [ipaddress.ip_network(c, strict=False) for c in args.admin_from]
            self.admin_serial_path = args.keyring + ".serial"
            try:
                with open(self.admin_serial_path, encoding="ascii") as f:
                    self.admin_serial = int(f.read().strip() or 0)
            except FileNotFoundError:
                pass
        self.guard = Guard(rate=args.handshake_rate, burst=args.handshake_burst,
                           max_failures=args.max_auth_failures, ban_s=args.ban_seconds)
        self.policy = EgressPolicy(args.allow_private, args.allow_cidr or [], args.deny_cidr or [],
                                   [int(p) for p in (args.deny_port or ["25"])])
        self.upstream_ssl = ssl.create_default_context()
        self.carriers = {}
        self.cid_seq = 0
        self.unauth = 0
        self.replay = ReplayCache(args.clock_skew)
        self.per_key_carriers = {}
        self.cert_hash = b""
        self.tls_ctx = None
        self.tls_after_admit = hasattr(asyncio.StreamWriter, "start_tls")
        self.listeners = []
        self.stopping = False
        # packet mode
        self.tun_backend = None
        self.tun_sessions = {}
        self.tun_by_ip = {}
        self.tun_net = ipaddress.ip_network(args.tun_net)
        self.tun_gw = next(self.tun_net.hosts())
        self.tun_free = [ip for ip in self.tun_net.hosts() if ip != self.tun_gw]
        self.tun_free.reverse()
        self.vpns = VpnManager(self.make_vpn_link, None, self.tun_net,
                               "" if getattr(args, "tun", False) else "packet mode is off on this server")
        self.vpn_gen = 0
        self.vpn_lock = None
        stats_path = args.stats_file or (os.path.join(args.state_dir, "stats.json") if args.state_dir else "")
        self.stats = StatsRecorder(stats_path)
        self.places = Places(self.stats.extra, args.geoip_url, args.geoip_private, args.ground_probe)
        self.stats_url = ""
        self.last_probe = 0.0
        self.last_save = time.monotonic()

    # ---------- setup ----------
    def make_tls(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(self.args.cert, self.args.key)
        # v5 clients and anyone else (browsers, scanners) negotiate http/1.1; "satmux/4" is offered
        # only while old clients are still accepted (--no-v4 removes it).
        ctx.set_alpn_protocols([V5_ALPN] + ([V4_ALPN] if self.args.accept_v4 else []))
        self.tls_ctx = ctx
        self.cert_hash = cert_pin_from_pem(self.args.cert)

    async def start(self):
        a = self.args
        self.make_tls()
        if a.tun:
            if a.tun_backend == "loopback":
                self.tun_backend = LoopbackBackend(self.tun_deliver)
            else:
                stats_ports = (a.health_port,) if a.health_port and a.stats_on_tunnel else ()
                self.tun_backend = LinuxTunBackend(self.tun_deliver, a.tun_name, self.tun_gw, self.tun_net,
                                                   a.tun_mtu, a.tun_setup, stats_ports)
        self.vpn_lock = asyncio.Lock()
        if a.tun and getattr(a, "vpn_backend", "wg") == "wg":
            if isinstance(self.tun_backend, LinuxTunBackend) and a.tun_setup:
                self.vpns.run = run_quiet
            else:
                self.vpns.unavailable = "VPNs need the TUN device with --tun-setup"
        if self.tls_after_admit:
            # Rate limits and the unauthenticated-connection cap apply before any TLS work.
            srv = await asyncio.start_server(self.handle_v4, a.host, a.port)
        else:  # Python < 3.11: no StreamWriter.start_tls
            srv = await asyncio.start_server(self.handle_v4, a.host, a.port, ssl=self.tls_ctx,
                                             ssl_handshake_timeout=a.handshake_timeout)
        self.listeners.append(srv)
        log(f"[satmux-server {__version__}] carrier v4 (TLS) on {a.host}:{a.port} pin={self.cert_hash.hex()}")
        if a.legacy_port:
            srv3 = await asyncio.start_server(self.handle_v3, a.host, a.legacy_port)
            self.listeners.append(srv3)
            log(f"[satmux-server] LEGACY carrier v3 (plaintext frames) on {a.host}:{a.legacy_port}")
        if a.health_port:
            hs = await asyncio.start_server(self.handle_health, a.health_host, a.health_port)
            self.listeners.append(hs)
            log(f"[satmux-server] health on http://{a.health_host}:{a.health_port}/healthz")
        if a.tun and a.health_port and a.stats_on_tunnel and isinstance(self.tun_backend, LinuxTunBackend) and a.tun_setup:
            ts = await asyncio.start_server(self.handle_health, str(self.tun_gw), a.health_port)
            self.listeners.append(ts)
            self.stats_url = f"http://{self.tun_gw}:{a.health_port}/"
            log(f"[satmux-server] stats page for packet-mode clients on {self.stats_url}")
        if a.tun:
            log(f"[satmux-server] packet mode: backend={self.tun_backend.name} net={self.tun_net} gw={self.tun_gw}")
        asyncio.create_task(self.housekeeping())
        asyncio.ensure_future(self.places.locate_relay())

    def gauges(self):
        return {
            "carriers_active": len(self.carriers),
            "handshakes_in_progress": self.unauth,
            "tun_sessions_active": len(self.tun_sessions),
            "streams_active": sum(len(c.streams) for c in self.carriers.values()),
            "keys_active": len(self.keyring.active()),
        }

    def live_stats(self, minutes: int) -> dict:
        snap = self.stats.snapshot(minutes)
        now = time.time()
        snap.update({
            "server": f"satmux/{__version__}",
            "uptime": int(now - self.metrics.started),
            "now": int(now),
            "carriers": [{
                "id": c.cid, "key": c.key_name, "peer": c.peer, "version": c.version, "age": int(now - c.started),
                "rtt_ms": round(c.rtt_ms, 1) if c.rtt_measured else None, "streams": len(c.streams),
                "packet": c.tun_session is not None, "tx": c.tx_bytes, "rx": c.rx_bytes,
            } for c in sorted(self.carriers.values(), key=lambda c: c.cid)],
            "sessions": len({c.session_key for c in self.carriers.values()}),
            "tun_sessions": len(self.tun_sessions),
            "keys_active": [n for n, _ in self.keyring.active()],
            "places": self.places.describe(snap.pop("egress")),
            "features": {"tun": bool(self.args.tun), "legacy": bool(self.args.legacy_port)},
        })
        return snap

    def tunnel_device(self, writer) -> str | None:
        """The device (key name) behind a connection from a tunnel address, else None."""
        peer = writer.get_extra_info("peername")
        try:
            s = getattr(self, "tun_by_ip", {}).get(ipaddress.ip_address(peer[0]).packed)
        except (TypeError, ValueError, IndexError):
            return None
        return s.key[0] if s is not None and isinstance(s.key, tuple) else None

    def make_vpn_link(self, v: dict, ifname: str):
        if getattr(self.args, "vpn_backend", "wg") == "test":
            return TestLink(v, ifname)
        if v["type"] == "openvpn":
            return OpenVpnLink(v, ifname, getattr(self.args, "vpn_openvpn", "openvpn"))
        return WgGoLink(v, ifname, self.args.vpn_wireguard_go, self.args.vpn_amneziawg_go)

    async def vpn_configure(self, items):
        async with self.vpn_lock:   # pushes apply in the order they came
            if await asyncio.to_thread(self.vpns.configure, items):
                await asyncio.to_thread(self.vpns.status)
                self.vpns.take_changed()
                self.vpn_sync()

    def vpn_sync(self):
        """Installs the routes for every device address in the background (a snapshot taken now)."""
        if self.vpns.run is None:
            return
        self.vpn_gen += 1
        sessions = {str(s.ip): s.key[0] for s in self.tun_sessions.values() if isinstance(s.key, tuple)}
        asyncio.get_running_loop().run_in_executor(None, self.vpns.sync_sessions, sessions, self.vpn_gen)

    def regions_for(self, device: str | None) -> dict:
        """What one device sees: its own list (up to 10) with state and pins, the recommended ones, and
        every region it can choose from."""
        doc = self.regions_doc or {}
        mine = (doc.get("devices") or {}).get(device)
        regions = doc.get("regions", [])
        if mine is not None:
            by_key = {r.get("key"): r for r in regions}
            regions = [by_key[k] for k in mine if k in by_key]
        return {"regions": regions, "catalog": doc.get("catalog", []), "recommended": doc.get("recommended", []),
                "default": (doc.get("defaults") or {}).get(device, "auto"),
                "max": doc.get("max", 10), "idle_minutes": doc.get("idle_minutes", 15),
                "can_start": device in (doc.get("starters") or []), "available": self.regions_doc is not None}

    def region_wish(self, device: str | None, path: str, body: bytes) -> tuple[str, dict]:
        """POST /regions/start or /regions/stop {"region": key}, or /regions/choose {"regions": [keys]}."""
        if not device:
            return "403 Forbidden", {"error": "only through the tunnel"}
        doc = self.regions_doc or {}
        if device not in (doc.get("starters") or []):
            return "403 Forbidden", {"error": "this device may not start regions"}
        try:
            req = json.loads(body or b"{}")
        except ValueError:
            return "400 Bad Request", {"error": "not JSON"}
        known = {r.get("key") for r in doc.get("catalog", [])}
        offered = {r.get("key") for r in self.regions_for(device)["regions"]}
        if path in ("/regions/start", "/regions/stop") and req.get("region") in offered:
            wish = {"device": device, "action": path.rsplit("/", 1)[1], "region": req["region"], "t": int(time.time())}
        elif path == "/regions/choose" and isinstance(req.get("regions"), list) \
                and all(k in known for k in req["regions"]):
            wish = {"device": device, "action": "choose", "regions": req["regions"][:doc.get("max", 10)],
                    "t": int(time.time())}
        else:
            return "400 Bad Request", {"error": "unknown region"}
        self.region_wants = (self.region_wants + [wish])[-20:]
        return "202 Accepted", {"ok": True}

    async def handle_health(self, reader, writer):
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=5)
            length = 0
            for _ in range(100):
                h = await asyncio.wait_for(reader.readline(), timeout=5)
                if h in (b"\r\n", b"\n", b""):
                    break
                k, _, v = h.partition(b":")
                if k.strip().lower() == b"content-length" and v.strip().isdigit():
                    length = min(int(v.strip()), 8192)
            parts = line.decode("latin-1", errors="replace").split(" ")
            method = parts[0]
            target = urllib.parse.urlsplit(parts[1] if len(parts) > 1 else "/")
            path, query = target.path or "/", dict(urllib.parse.parse_qsl(target.query))
            code, extra = "200 OK", ""
            if method == "POST" and path in ("/regions/start", "/regions/stop", "/regions/choose"):
                body = await asyncio.wait_for(reader.readexactly(length), timeout=5) if length else b""
                code, answer = self.region_wish(self.tunnel_device(writer), path, body)
                body, ctype = json.dumps(answer).encode(), "application/json"
            elif path == "/vpn.json" or (method == "POST" and path == "/vpn/select"):
                body = await asyncio.wait_for(reader.readexactly(length), timeout=5) if length and method == "POST" else b""
                device = self.tunnel_device(writer)
                if not device:
                    code, answer = "403 Forbidden", {"error": "only through the tunnel"}
                elif method == "POST":
                    code, answer = await asyncio.to_thread(self.vpns.select, device, body)
                    if code.startswith("200"):
                        self.vpn_sync()
                else:
                    answer = await asyncio.to_thread(self.vpns.device_doc, device)
                body = json.dumps(answer, separators=(",", ":")).encode()
                ctype, extra = "application/json", "Cache-Control: no-store\r\n"
            elif path == "/regions.json":
                body = json.dumps(self.regions_for(self.tunnel_device(writer)), separators=(",", ":")).encode()
                ctype, extra = "application/json", "Cache-Control: no-store\r\n"
            elif path == "/metrics":
                body, ctype = self.metrics.render(self.gauges()).encode(), "text/plain; version=0.0.4"
            elif path == "/healthz":
                body, ctype = f"ok {__version__}\n".encode(), "text/plain"
            elif path == "/stats.json":
                try:
                    minutes = int(query.get("minutes", "60"))
                except ValueError:
                    minutes = 60
                body = json.dumps(self.live_stats(minutes), separators=(",", ":")).encode()
                ctype, extra = "application/json", "Cache-Control: no-store\r\n"
            elif path in ("/", "/stats"):
                body, ctype = STATS_HTML.encode(), "text/html; charset=utf-8"
                extra = "Content-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'\r\n"
            else:
                code, body, ctype = "404 Not Found", b"not found\n", "text/plain"
            writer.write(f"HTTP/1.1 {code}\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\n{extra}"
                         f"Connection: close\r\n\r\n".encode() + body)
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    def tune_routes(self):
        """Raise the initial congestion window on the default IPv4 routes (see --initcwnd). Re-applied
        from housekeeping: a DHCP renewal can rewrite the route without it."""
        n = getattr(self.args, "initcwnd", 0)
        if not n or not sys.platform.startswith("linux") or os.geteuid() != 0 or not shutil.which("ip"):
            return
        try:
            routes = subprocess.run(["ip", "-4", "route", "show", "default"], capture_output=True, text=True,
                                    timeout=5).stdout.splitlines()
        except (OSError, subprocess.TimeoutExpired):
            return
        for line in routes:
            words = line.split()
            if not words or (f"initcwnd {n}" in line and f"initrwnd {n}" in line):
                continue
            for opt in ("initcwnd", "initrwnd"):   # drop old values before appending ours
                if opt in words:
                    i = words.index(opt)
                    del words[i:i + 2]
            r = subprocess.run(["ip", "route", "change", *words, "initcwnd", str(n), "initrwnd", str(n)],
                               capture_output=True, text=True, timeout=5)
            if r.returncode == 0 and not getattr(self, "_routes_logged", False):
                log(f"[satmux-server] initial TCP window {n} on the default route ({' '.join(words[:3])})")
                self._routes_logged = True

    async def housekeeping(self):
        await asyncio.to_thread(self.tune_routes)
        last_routes = last_vpn_retry = time.monotonic()
        while not self.stopping:
            await asyncio.sleep(min(5.0, max(0.2, self.args.idle_timeout / 3)))
            now = time.monotonic()
            if self.vpns.vpns and not self.vpn_lock.locked():
                if now - last_vpn_retry > 60:
                    last_vpn_retry = now
                    if await asyncio.to_thread(self.vpns.retry):
                        self.vpn_sync()
                await asyncio.to_thread(self.vpns.status)
                if self.vpns.take_changed():   # an OpenVPN connected (or its interface went): routes again
                    self.vpn_sync()
            if now - last_routes > 600:
                last_routes = now
                await asyncio.to_thread(self.tune_routes)
            for cc in list(self.carriers.values()):
                if now - cc.last_rx > self.args.idle_timeout:
                    self.metrics.inc("carriers_idle_closed")
                    await cc.close_all()
                elif cc.key_name and not self.keyring.is_active(cc.key_name):
                    await self.goaway(cc, "key revoked or expired")
            for s in list(self.tun_sessions.values()):
                if not s.carriers and s.empty_since and now - s.empty_since > self.args.tun_session_linger:
                    self.drop_tun_session(s)
            self.stats.gauge("carriers", len(self.carriers))
            if self.args.rtt_probe_interval > 0 and now - self.last_probe >= self.args.rtt_probe_interval:
                self.last_probe = now
                probe = RTT_PROBE + struct.pack("!d", time.monotonic())
                for cc in list(self.carriers.values()):
                    if cc.version == 4:
                        await cc.send_ctrl(FT_PING, 0, probe)
            if now - self.last_save >= 60:
                self.last_save = now
                self.stats.save()

    async def goaway(self, cc, reason: str):
        await cc.send_ctrl(FT_GOAWAY, 0, json.dumps({"reason": reason}).encode())
        try:
            await asyncio.wait_for(cc.writer.drain(), timeout=2)
        except Exception:
            pass
        await cc.close_all()

    def reload_keys(self):
        try:
            self.keyring.reload()
            log(f"[satmux-server] keyring reloaded: {', '.join(n for n, _ in self.keyring.active())}")
        except Exception as e:
            log(f"[satmux-server] keyring reload failed, keeping old keys: {e}")

    async def shutdown(self):
        self.stopping = True
        for s in self.listeners:
            s.close()
        await asyncio.gather(*(self.goaway(c, "server shutting down") for c in list(self.carriers.values())),
                             return_exceptions=True)
        await asyncio.to_thread(self.vpns.close)
        if self.tun_backend:
            self.tun_backend.close()
        self.stats.save()

    # ---------- carriers ----------
    def peer_ip(self, writer) -> str:
        pn = writer.get_extra_info("peername")
        return pn[0] if pn else "?"

    def admit(self, writer):
        ip = self.peer_ip(writer)
        if self.stopping or self.unauth >= self.args.max_handshakes or not self.guard.allow(ip):
            self.metrics.inc("handshakes_refused")
            writer.close()
            return None
        sock = writer.get_extra_info("socket")
        if sock:
            tune_socket(sock, mss=1280)
        return ip

    def auth_failed(self, ip: str, why: str):
        self.metrics.inc("handshakes_failed")
        self.stats.add("auth_failures")
        if self.guard.fail(ip):
            self.metrics.inc("bans")
            log(f"[satmux-server] banned {ip} for {self.args.ban_seconds:.0f}s after repeated auth failures")
        if self.args.verbose:
            log(f"[satmux-server] auth failed from {ip}: {why}")

    def key_has_room(self, name: str) -> bool:
        return self.per_key_carriers.get(name, 0) < self.args.max_carriers_per_key

    async def handle_v4(self, reader, writer):
        """Carrier port: v5 (client speaks first) or, while --no-v4 is not set, v4 for clients that
        negotiate ALPN "satmux/4". Anyone without a valid key sees a plain web server's 404."""
        ip = self.admit(writer)
        if ip is None:
            return
        self.unauth += 1
        authed = sess_id = None
        version = V5_VERSION
        try:
            if self.tls_after_admit:
                await writer.start_tls(self.tls_ctx, ssl_handshake_timeout=self.args.handshake_timeout)
            sslobj = writer.get_extra_info("ssl_object")
            alpn = sslobj.selected_alpn_protocol() if sslobj else None
            if alpn == V4_ALPN and self.args.accept_v4:
                version = V4_VERSION
                authed, sess_id = await self.handshake_v4(reader, writer)
            else:
                authed, sess_id = await self.handshake_v5(reader, writer)
            if not self.key_has_room(authed[0]):
                self.metrics.inc("carriers_refused_limit")
                writer.close()
                return
        except (PermissionError, ProtocolError) as e:
            # Only a wrong key or a wrong protocol counts towards a ban: dropped or timed-out
            # handshakes are normal on cabin Wi-Fi and must not lock the passenger out.
            self.auth_failed(ip, repr(e))
            writer.close()
            return
        except AdminPushed:
            writer.close()
            return
        except ClockSkew as e:
            self.metrics.inc("handshakes_clock_skew")
            log(f"[satmux-server] refused {ip}: {e} (fix the device clock)")
            writer.close()
            return
        except Exception:
            self.metrics.inc("handshakes_aborted")
            writer.close()
            return
        finally:
            self.unauth -= 1
        self.metrics.inc("handshakes_ok")
        self.metrics.inc(f"handshakes_v{version}")
        cc = self.new_carrier(reader, writer, V4_VERSION, authed[0], ip, (authed[0], sess_id))
        await self.carrier_loop(cc)

    def server_info(self) -> bytes:
        return json.dumps({
            "server": f"satmux/{__version__}",
            "features": ["stream", "fetch"] + (["tun"] if self.args.tun else []),
            "ping_interval": self.args.ping_interval,
            "idle_timeout": self.args.idle_timeout,
            "max_streams": self.args.max_streams,
        }, separators=(",", ":")).encode()

    async def handshake_v4(self, reader, writer):
        nonce = os.urandom(32)
        writer.write(V4_MAGIC + nonce)
        await writer.drain()
        hello = await asyncio.wait_for(reader.readexactly(V4_CLIENT_HELLO_LEN), timeout=self.args.handshake_timeout)
        if hello[:4] != V4_MAGIC or hello[4] != V4_VERSION:
            raise ProtocolError("bad magic or version")
        flags, sess_id, cmac = hello[5], hello[6:22], hello[22:54]
        authed = None
        for name, psk in self.keyring.active():
            if hmac.compare_digest(cmac, v4_client_mac(psk, nonce, flags, sess_id, self.cert_hash)):
                authed = (name, psk)
        if not authed:
            raise PermissionError("bad client mac")
        if self.key_has_room(authed[0]):
            info = self.server_info()
            writer.write(v4_server_mac(authed[1], nonce, sess_id, self.cert_hash) + struct.pack("!H", len(info)) + info)
            await writer.drain()
        return authed, sess_id

    async def handshake_v5(self, reader, writer):
        timeout = self.args.handshake_timeout
        head = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
        if head != V5_MAGIC:
            if await self.decoy(reader, writer, head):
                raise AdminPushed()
            raise ProtocolError("not a satmux client")
        hello = head + await asyncio.wait_for(reader.readexactly(V5_CLIENT_HELLO_LEN - 4), timeout=timeout)
        if hello[4] != V5_VERSION:
            await self.decoy(reader, writer, b"")
            raise ProtocolError("unsupported version")
        flags, sess_id = hello[5], hello[6:22]
        ts = struct.unpack("!Q", hello[22:30])[0]
        cnonce, cmac = hello[30:46], hello[46:78]
        authed = None
        for name, psk in self.keyring.active():
            if hmac.compare_digest(cmac, v5_client_mac(psk, flags, sess_id, ts, cnonce, self.cert_hash)):
                authed = (name, psk)
        if not authed:
            await self.decoy(reader, writer, b"")
            raise PermissionError("bad client mac")
        if abs(time.time() - ts) > self.args.clock_skew:
            await self.decoy(reader, writer, b"")
            raise ClockSkew(f"key {authed[0]}: client clock off by {time.time() - ts:+.0f}s")
        if not self.replay.add(cnonce, ts):
            self.metrics.inc("handshakes_replayed")
            await self.decoy(reader, writer, b"")
            raise PermissionError("replayed hello")
        if self.key_has_room(authed[0]):
            info = self.server_info()
            writer.write(v5_server_mac(authed[1], cnonce, sess_id, self.cert_hash) + struct.pack("!H", len(info)) + info)
            await writer.drain()
        return authed, sess_id

    async def decoy(self, reader, writer, head: bytes) -> bool:
        """What a client without a key sees: an ordinary web server answering 404. Reads the rest of
        an HTTP request head first (bounded), like a web server would. Returns True when the request
        was a keyring push from an admin network that was accepted (answered 204)."""
        data = head
        try:
            if head and b"\r\n\r\n" not in data:
                deadline = time.monotonic() + 5
                while b"\r\n\r\n" not in data and len(data) < 8192 and time.monotonic() < deadline:
                    chunk = await asyncio.wait_for(reader.read(4096), timeout=max(0.1, deadline - time.monotonic()))
                    if not chunk:
                        break
                    data += chunk
            if self.admin_nets and data.startswith(b"POST " + PAIR_PATH + b" "):
                if await self.pair_post(reader, writer, data):
                    writer.write(b"HTTP/1.1 204 No Content\r\nServer: nginx\r\nConnection: close\r\n\r\n")
                    await asyncio.wait_for(writer.drain(), timeout=5)
                    return True
            if self.admin_peer(writer) and data.startswith(b"POST " + ADMIN_PATH + b" "):
                if await self.keyring_push(reader, data):
                    if b"\r\naccept: application/json" in data.split(b"\r\n\r\n", 1)[0].lower():
                        tun = None
                        if isinstance(self.tun_backend, LinuxTunBackend):   # runs iptables/nft: off the loop
                            tun = await asyncio.to_thread(self.tun_backend.health)
                        body = json.dumps(self.admin_report(tun), separators=(",", ":")).encode()
                        writer.write(b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: application/json\r\n"
                                     b"Content-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
                    else:   # satmuxctl before 0.5
                        writer.write(b"HTTP/1.1 204 No Content\r\nServer: nginx\r\nConnection: close\r\n\r\n")
                    await asyncio.wait_for(writer.drain(), timeout=5)
                    return True
            writer.write(DECOY_RESPONSE)
            await asyncio.wait_for(writer.drain(), timeout=5)
        except Exception:
            pass
        self.metrics.inc("decoy_responses")
        return False

    def admin_report(self, tun=None) -> dict:
        """The answer to an accepted keyring push: where this relay is and where its clients' traffic
        reached the internet in the last hour (city level and the exit's /24, no addresses), so
        satmuxctl can start the region nearest a far-away exit point."""
        places = self.places.describe(self.stats.snapshot(60)["egress"])
        exits = [{"last_seen": r.get("last_seen", 0), "carriers": r.get("carriers", 0), "ground_ms": r.get("ground_ms"),
                  "net": exit_net(r["ip"]), **{k: (r.get("geo") or {}).get(k) for k in ("city", "country", "org", "loc")}}
                 for r in places["exits"][:20]]
        relay = places["relay"] or {}
        wants, self.region_wants = self.region_wants, []
        return {"relay": {k: relay.get(k) for k in ("city", "country", "loc")}, "exits": exits,
                "health": self.health_report(tun), "wants": wants, "devices": self.device_report(),
                "pairing": self.pair_report(), "vpns": self.vpns.report()}

    def device_report(self) -> dict:
        """Per device (keyring name): connected now, when last seen (epoch s), carriers open."""
        now = int(time.time())
        out = {}
        for name, _ in self.keyring.active():
            n = self.per_key_carriers.get(name, 0)
            seen = now if n else self.key_seen.get(name)
            out[name] = {"connected": n > 0, "last_seen": int(seen) if seen else None, "carriers": n}
        return out

    def pair_open(self) -> set:
        """The codes satmuxctl has open; none when it has not pushed for a while."""
        return self.pair_codes if time.time() - self.pair_codes_at <= ADMIN_MAX_AGE else set()

    def pair_report(self) -> list:
        now, open_codes = time.time(), self.pair_open()
        self.pair_pending = {k: r for k, r in self.pair_pending.items()
                             if r["code"] in open_codes and now - r["t"] <= PAIR_TTL}
        return sorted(self.pair_pending.values(), key=lambda r: r["t"])

    async def pair_post(self, reader, writer, head: bytes) -> bool:
        """A pairing request from a new relay (anyone may send one). Kept when satmuxctl issued its
        code; anything else is dropped without a word (the decoy answers)."""
        try:
            if not self.pair_bucket.take():
                raise ValueError("rate")
            hdr, _, body = head.partition(b"\r\n\r\n")
            length = 0
            for line in hdr.split(b"\r\n")[1:]:
                k, _, v = line.partition(b":")
                if k.strip().lower() == b"content-length":
                    length = int(v.strip())
            if not 0 < length <= PAIR_MAX_BODY:
                raise ValueError("bad length")
            while len(body) < length:
                chunk = await asyncio.wait_for(reader.read(length - len(body)), timeout=5)
                if not chunk:
                    raise ValueError("short body")
                body += chunk
            req = parse_pair_request(body[:length])
            if req["code"] not in self.pair_open():
                raise ValueError("unknown code")
            seen = self.peer_ip(writer)
            if seen.startswith("::ffff:"):
                seen = seen[7:]
            self.pair_report()   # drops expired ones
            same = sorted((r for r in self.pair_pending.values()
                           if r["code"] == req["code"] and r["seen"] != seen), key=lambda r: r["t"])
            for r in same[:max(0, len(same) - PAIR_PER_CODE + 1)]:
                self.pair_pending.pop((r["code"], r["seen"]), None)
            self.pair_pending[(req["code"], seen)] = dict(req, seen=seen, t=int(time.time()))
            while len(self.pair_pending) > PAIR_MAX:
                self.pair_pending.pop(min(self.pair_pending, key=lambda k: self.pair_pending[k]["t"]))
            self.metrics.inc("pairing_requests")
            log(f"[satmux-server] pairing request from {seen} for {req['name'] or 'a new server'}")
            return True
        except Exception:
            self.metrics.inc("pairing_requests_dropped")
            return False

    HEALTH_COUNTERS = ("handshakes_ok", "handshakes_failed", "handshakes_aborted", "carriers_idle_closed",
                       "carriers_refused_limit", "protocol_errors", "bans", "streams_opened", "streams_denied_policy",
                       "tun_sessions_created", "tun_packets_up", "tun_packets_down", "tun_drops_no_session",
                       "tun_drops_policy", "tun_drops_gateway", "tun_drops_spoofed", "tun_drops_malformed",
                       "tun_drops_queue")

    def health_report(self, tun=None) -> dict:
        """Counters since start and the packet-mode self check, for satmuxctl's log and page."""
        h = {"version": __version__, "uptime_s": int(time.time() - self.metrics.started),
             "carriers": len(self.carriers), "tun_sessions": len(getattr(self, "tun_by_ip", {}) or {}),
             "counters": {k: self.metrics.c.get(k, 0) for k in self.HEALTH_COUNTERS}}
        if tun is not None:
            h["tun"] = tun
        return h

    def admin_peer(self, writer) -> bool:
        if not self.admin_nets:
            return False
        peer = writer.get_extra_info("peername")
        try:
            ip = ipaddress.ip_address(peer[0])
        except (TypeError, ValueError, IndexError):
            return False
        return any(ip in net for net in self.admin_nets)

    async def keyring_push(self, reader, head: bytes) -> bool:
        """Checks and applies a signed keyring (see ADMIN_*). Any failure: False (the decoy answers)."""
        try:
            hdr, _, rest = head.partition(b"\r\n\r\n")
            length = 0
            for line in hdr.split(b"\r\n")[1:]:
                k, _, v = line.partition(b":")
                if k.strip().lower() == b"content-length":
                    length = int(v.strip())
            if not 0 < length <= ADMIN_MAX_BODY:
                raise ValueError("bad length")
            body = rest
            while len(body) < length:
                chunk = await asyncio.wait_for(reader.read(length - len(body)), timeout=10)
                if not chunk:
                    raise ValueError("short body")
                body += chunk
            doc = json.loads(body[:length])
            if not (isinstance(doc.get("serial"), int) and isinstance(doc.get("issued"), int)
                    and isinstance(doc.get("keyring"), str) and isinstance(doc.get("sig"), str)):
                raise ValueError("bad fields")
            if str(doc.get("relay", "")).lower() != self.args.relay_name.lower():
                raise ValueError(f"for another relay ({doc.get('relay')})")
            if abs(time.time() - doc["issued"]) > ADMIN_MAX_AGE:
                raise ValueError("stale")
            if doc["serial"] <= self.admin_serial:
                raise ValueError(f"serial {doc['serial']} not newer than {self.admin_serial}")
            ok = await asyncio.to_thread(ed25519_verify, self.args.admin_pubkey, keyring_push_message(doc),
                                         bytes.fromhex(doc["sig"]))
            if not ok:
                raise ValueError("bad signature")
            if not Keyring.parse(doc["keyring"]):
                raise ValueError("empty keyring")
            codes = doc.get("pair_codes")
            if isinstance(codes, list):   # satmuxctl from 0.9: its open pairing codes (it alone issues them)
                self.pair_codes = {c for c in codes[:64] if isinstance(c, str) and PAIR_CODE_RE.match(c)}
                self.pair_codes_at = time.time()
            if isinstance(doc.get("regions"), dict) and isinstance(doc.get("regions_sig"), str):
                if await asyncio.to_thread(ed25519_verify, self.args.admin_pubkey, regions_push_message(doc),
                                           bytes.fromhex(doc["regions_sig"])):
                    self.regions_doc = doc["regions"]
                else:
                    log("[satmux-server] regions document refused: bad signature")
            vpns = None
            if isinstance(doc.get("vpns"), list) and isinstance(doc.get("vpns_sig"), str):
                if await asyncio.to_thread(ed25519_verify, self.args.admin_pubkey, vpns_push_message(doc),
                                           bytes.fromhex(doc["vpns_sig"])):
                    vpns = doc["vpns"]   # kept in memory only (VpnManager); never written below
                else:
                    log("[satmux-server] VPN list refused: bad signature")
            try:
                with open(self.args.keyring, encoding="utf-8") as f:
                    unchanged = f.read() == doc["keyring"]
            except OSError:
                unchanged = False
            tmp = self.args.keyring + ".new"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(doc["keyring"])
            os.replace(tmp, self.args.keyring)
            self.admin_serial = doc["serial"]
            with open(self.admin_serial_path, "w", encoding="ascii") as f:
                f.write(str(self.admin_serial))
            self.metrics.inc("keyring_pushes")
            if vpns is not None:
                asyncio.ensure_future(self.vpn_configure(vpns))
            if not unchanged:   # pushes come every few seconds; only a new keyring is news
                log(f"[satmux-server] keyring push {doc['serial']} applied")
                self.reload_keys()
            return True
        except Exception as e:
            self.metrics.inc("keyring_pushes_refused")
            log(f"[satmux-server] keyring push refused: {e}")
            return False

    async def handle_v3(self, reader, writer):
        ip = self.admit(writer)
        if ip is None:
            return
        self.unauth += 1
        authed = None
        try:
            nonce = os.urandom(32)
            writer.write(nonce)
            await writer.drain()
            hello = await asyncio.wait_for(reader.readexactly(48), timeout=self.args.handshake_timeout)
            sess_id, cmac = hello[:16], hello[16:48]
            for name, psk in self.keyring.active():
                exp = hmac.new(psk, b"ORB-MUX-V3" + nonce + sess_id, hashlib.sha256).digest()
                if hmac.compare_digest(cmac, exp):
                    authed = (name, psk)
            if not authed:
                raise PermissionError("bad client mac")
            if not self.key_has_room(authed[0]):
                writer.close()
                return
            writer.write(hmac.new(authed[1], b"ORB-MUX-V3-OK" + nonce + sess_id, hashlib.sha256).digest())
            await writer.drain()
        except PermissionError as e:
            self.auth_failed(ip, repr(e))
            writer.close()
            return
        except Exception:
            self.metrics.inc("handshakes_aborted")
            writer.close()
            return
        finally:
            self.unauth -= 1
        self.metrics.inc("handshakes_ok_v3")
        c2s, s2c = v3_keys(authed[1], nonce, sess_id)
        cc = self.new_carrier(reader, writer, 3, authed[0], ip, (authed[0], sess_id), tx_key=s2c, rx_key=c2s)
        await self.carrier_loop(cc)

    def new_carrier(self, reader, writer, version, key_name, ip, session_key, tx_key=b"", rx_key=b""):
        self.cid_seq += 1
        cc = CarrierConn(self.cid_seq, reader, writer, True, tx_key, rx_key, version)
        cc.key_name, cc.peer, cc.session_key = key_name, ip, session_key
        cc.open_bucket = TokenBucket(self.args.open_rate, self.args.open_burst)
        cc.on_tx = lambda c, n: self.stats.add("wire_down", n, c.key_name)
        self.stats.add("handshakes")
        self.stats.add_egress(ip, carrier=True)
        self.places.see(ip)
        self.carriers[cc.cid] = cc
        self.per_key_carriers[key_name] = self.per_key_carriers.get(key_name, 0) + 1
        if self.args.verbose:
            log(f"[satmux-server] carrier #{cc.cid} v{version} key={key_name} from {ip}")
        return cc

    async def carrier_loop(self, cc: CarrierConn):
        try:
            while cc.alive:
                ftype, sid, payload = await cc.read_frame()
                self.metrics.inc("bytes_rx", HDR_LEN + len(payload))
                self.stats.add("wire_up", HDR_LEN + len(payload), cc.key_name)
                await self.on_frame(cc, ftype, sid, payload)
        except ProtocolError as e:
            self.metrics.inc("protocol_errors")
            if self.args.verbose:
                log(f"[satmux-server] carrier #{cc.cid} protocol error: {e}")
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError, OSError):
            pass
        finally:
            await cc.close_all()
            self.carriers.pop(cc.cid, None)
            self.per_key_carriers[cc.key_name] = max(0, self.per_key_carriers.get(cc.key_name, 1) - 1)
            self.key_seen[cc.key_name] = time.time()
            s = cc.tun_session
            if s:
                s.carriers.pop(cc.cid, None)
                if not s.carriers:
                    s.empty_since = time.monotonic()

    async def on_frame(self, cc: CarrierConn, ftype: int, sid: int, payload: bytes):
        if ftype == FT_PING:
            await cc.send_ctrl(FT_PONG, 0, payload[:64])
            return
        if ftype == FT_PONG:
            if payload.startswith(RTT_PROBE) and len(payload) == len(RTT_PROBE) + 8:
                rtt = (time.monotonic() - struct.unpack("!d", payload[len(RTT_PROBE):])[0]) * 1000.0
                if 0 <= rtt < 120000:
                    cc.rtt_ms, cc.rtt_measured = rtt, True
                    self.stats.sample("rtt", rtt)
                    self.stats.add_egress(cc.peer, rtt=rtt)
            return
        if ftype == FT_IP and cc.version == 4:
            self.tun_from_client(cc, payload)
            return
        if ftype == FT_TUN_OPEN and cc.version == 4:
            await self.tun_open(cc, payload)
            return
        if ftype in (FT_OPEN, FT_FETCH):
            if sid == 0 or sid in cc.streams:
                raise ProtocolError(f"stream id {sid} invalid or in use")
            if len(cc.streams) >= self.args.max_streams or not cc.open_bucket.take():
                self.metrics.inc("streams_refused_limit")
                await cc.send_ctrl(FT_RST, sid, bytes([RST_LIMIT]))
                return
            if ftype == FT_OPEN:
                st = {"writer": None, "pending": [], "pending_bytes": 0, "eof_pending": False, "closed": False, "port": 0}
                cc.streams[sid] = st
                asyncio.create_task(self.open_target(cc, sid, st, payload))
            else:
                st = {"writer": None, "pending": None, "closed": False}
                cc.streams[sid] = st
                asyncio.create_task(self.ground_fetch(cc, sid, st, payload))
            return
        if ftype not in (FT_DATA_RAW, FT_DATA_ZLIB, FT_DATA_ENC, FT_FIN, FT_RST):
            raise ProtocolError(f"unknown frame type {ftype}")
        st = cc.streams.get(sid)
        if not st or st["closed"]:
            return
        if ftype == FT_FIN:
            if st["pending"] is not None:
                st["eof_pending"] = True
            elif st["writer"] is not None:
                try:
                    st["writer"].write_eof()
                except Exception:
                    pass
            return
        if ftype == FT_RST:
            st["closed"] = True
            cc.streams.pop(sid, None)
            if st["writer"] is not None:
                try:
                    st["writer"].close()
                except Exception:
                    pass
            return
        raw = cc.decode_data(ftype, payload)
        self.metrics.inc("stream_bytes_up", len(raw))
        self.stats.add("payload_up", len(raw), cc.key_name)
        self.stats.add("dwire_up", HDR_LEN + len(payload), cc.key_name)
        if st["pending"] is not None:
            st["pending_bytes"] += len(raw)
            if st["pending_bytes"] > self.args.max_pending:
                st["closed"] = True
                cc.streams.pop(sid, None)
                await cc.send_ctrl(FT_RST, sid, bytes([RST_LIMIT]))
                return
            st["pending"].append(raw)
        elif st["writer"] is not None:
            st["writer"].write(raw)
            if st["writer"].transport.get_write_buffer_size() > 262144:
                await st["writer"].drain()

    # ---------- stream mode ----------
    async def connect_checked(self, host: str, port: int, ssl_ctx=None):
        addrs = await self.policy.resolve(host, port)
        last = None
        for addr in addrs[:4]:
            try:
                return await asyncio.wait_for(
                    asyncio.open_connection(addr, port, ssl=ssl_ctx, server_hostname=host if ssl_ctx else None),
                    timeout=self.args.connect_timeout)
            except Exception as e:
                last = e
        raise ConnectionError(f"connect {host}:{port}: {last}")

    async def send_data(self, cc, sid, data: bytes, level: int, encrypt: bool = False, zc=None) -> bool:
        buf = cc.pack_data(sid, data, encrypt=encrypt, level=level)
        if zc is not None:
            zc.sent(buf)
        self.stats.add("payload_down", len(data), cc.key_name)
        self.stats.add("dwire_down", len(buf), cc.key_name)
        return await cc.send_raw(buf)

    async def pump_target_to_carrier(self, cc, sid, st, t_reader):
        zc = StreamCompression(st.get("port", 0))
        first = True
        try:
            while cc.alive and not st["closed"]:
                data = await t_reader.read(MAX_CHUNK)
                if not data:
                    await cc.send_ctrl(FT_FIN, sid)
                    break
                self.metrics.inc("stream_bytes_down", len(data))
                if first:
                    zc.first(data)
                    first = False
                if not await self.send_data(cc, sid, data, zc.level, zc=zc):
                    break
        except Exception:
            await cc.send_ctrl(FT_RST, sid, bytes([RST_CONNECT_FAILED]))
        finally:
            st["closed"] = True
            cc.streams.pop(sid, None)
            w = st.get("writer")
            if w:
                try:
                    w.close()
                except Exception:
                    pass

    async def open_target(self, cc, sid, st, payload):
        reason = RST_CONNECT_FAILED
        try:
            try:
                nul = payload.index(0)
                host = payload[:nul].decode("utf-8")
                port = struct.unpack("!H", payload[nul + 1:nul + 3])[0]
            except Exception:
                reason = RST_PROTOCOL
                raise
            st["port"] = port
            host = host.strip("[]")
            t0 = time.monotonic()
            try:
                if host == STATS_HOST and self.args.health_port:
                    hh = self.args.health_host if self.args.health_host not in ("0.0.0.0", "::", "") else "127.0.0.1"
                    t_reader, t_writer = await asyncio.wait_for(
                        asyncio.open_connection(hh, self.args.health_port), timeout=self.args.connect_timeout)
                else:
                    t_reader, t_writer = await self.connect_checked(host, port)
            except PermissionError:
                reason = RST_POLICY
                self.metrics.inc("streams_denied_policy")
                self.stats.add("denied")
                raise
            self.stats.sample("connect", (time.monotonic() - t0) * 1000.0)
            try:
                ipaddress.ip_address(host)
                saved = 1      # OPEN + first bytes in one burst: the connect round trip
            except ValueError:
                saved = 2      # ... and the DNS lookup, done on the ground
            self.stats.add("opens", 1, cc.key_name)
            self.stats.add("rtt_saved", saved, cc.key_name)
            sock = t_writer.get_extra_info("socket")
            if sock:
                tune_socket(sock, mss=1400)
            if st["closed"] or not cc.alive:
                t_writer.close()
                return
            self.metrics.inc("streams_opened")
            pending = st["pending"]
            st["pending"] = None
            st["writer"] = t_writer
            for chunk in pending:
                t_writer.write(chunk)
            if pending:
                await t_writer.drain()
            if st.get("eof_pending"):
                try:
                    t_writer.write_eof()
                except Exception:
                    pass
            asyncio.create_task(self.pump_target_to_carrier(cc, sid, st, t_reader))
        except Exception as e:
            if self.args.verbose:
                log(f"[satmux-server] open sid={sid} failed: {e}")
            if not st["closed"]:
                st["closed"] = True
                cc.streams.pop(sid, None)
                await cc.send_ctrl(FT_RST, sid, bytes([reason]))

    async def ground_fetch(self, cc, sid, st, payload):
        """1-RTT ground fetch: DNS + verified TLS + redirects on the ground, zlib on the way back."""
        enc = cc.version == 3

        async def send(data: bytes) -> bool:
            return await self.send_data(cc, sid, data, 6, encrypt=enc)

        redirects = 0
        try:
            self.metrics.inc("fetches")
            req_bytes = cc.unpack_enc(payload, 1 << 20) if enc else bounded_inflate(payload, 1 << 20)
            text = req_bytes.decode("utf-8", errors="replace").splitlines()
            method = text[0].strip().upper() if text else "GET"
            if method not in ("GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"):
                raise ValueError(f"method {method} not allowed")
            url = text[1].strip() if len(text) > 1 else ""
            extra_hdrs = [h for h in text[2:] if h and "\r" not in h]
            cur_url = url
            for _hop in range(6):
                p = urllib.parse.urlsplit(cur_url)
                scheme = p.scheme.lower()
                if scheme not in ("http", "https"):
                    raise ValueError(f"unsupported scheme: {scheme}")
                host = p.hostname
                if not host:
                    raise ValueError("no host in url")
                port = p.port or (443 if scheme == "https" else 80)
                path = (p.path or "/") + (f"?{p.query}" if p.query else "")
                t0 = time.monotonic()
                t_reader, t_writer = await self.connect_checked(host, port, self.upstream_ssl if scheme == "https" else None)
                if _hop == 0:
                    self.stats.sample("connect", (time.monotonic() - t0) * 1000.0)
                try:
                    default_port = 443 if scheme == "https" else 80
                    hdr_lines = [
                        f"{method} {path} HTTP/1.1",
                        f"Host: {host}" + (f":{port}" if port != default_port else ""),
                        "User-Agent: curl/8.7.1",
                        "Accept: */*",
                        "Accept-Encoding: identity",
                        "Connection: close",
                    ]
                    for eh in extra_hdrs:
                        k = eh.split(":", 1)[0].strip().lower()
                        if k and k not in ("host", "connection", "accept-encoding", "proxy-connection", "user-agent", "accept"):
                            hdr_lines.append(eh)
                    t_writer.write(("\r\n".join(hdr_lines) + "\r\n\r\n").encode("latin-1", errors="ignore"))
                    await t_writer.drain()

                    status_line = await asyncio.wait_for(t_reader.readline(), timeout=8.0)
                    if not status_line:
                        raise RuntimeError("empty upstream status")
                    parts = status_line.decode("latin-1", errors="replace").strip().split(" ", 2)
                    code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 502
                    resp_hdrs, location, is_chunked, content_len = [], None, False, None
                    for _ in range(200):
                        hl = await asyncio.wait_for(t_reader.readline(), timeout=8.0)
                        if hl in (b"\r\n", b"\n", b""):
                            break
                        low = hl.lower()
                        if low.startswith(b"location:"):
                            location = hl.split(b":", 1)[1].strip().decode("latin-1")
                        if low.startswith(b"transfer-encoding:") and b"chunked" in low:
                            is_chunked = True
                            continue
                        if low.startswith(b"content-length:"):
                            try:
                                content_len = int(hl.split(b":", 1)[1].strip())
                            except Exception:
                                pass
                            continue
                        if low.startswith(b"connection:"):
                            continue
                        resp_hdrs.append(hl)

                    if code in (301, 302, 303, 307, 308) and location and _hop < 5:
                        redirects += 1
                        t_writer.close()
                        cur_url = urllib.parse.urljoin(cur_url, location)
                        if code == 303:
                            method = "GET"
                        continue

                    cl_hdr = f"Content-Length: {content_len}\r\n".encode() if (content_len is not None and not is_chunked) else b""
                    buf = bytearray(status_line + b"".join(resp_hdrs) + cl_hdr
                                    + b"Connection: close\r\nX-Satmux: 1-RTT-Ground-TLS\r\n\r\n")

                    async def flush_full(buf: bytearray) -> bool:
                        while len(buf) >= MAX_CHUNK:
                            piece = bytes(buf[:MAX_CHUNK])
                            del buf[:MAX_CHUNK]
                            if not await send(piece):
                                return False
                        return True

                    if method == "HEAD" or code in (204, 304) or content_len == 0:
                        pass
                    elif is_chunked:
                        while not st["closed"]:
                            sz_line = await asyncio.wait_for(t_reader.readline(), timeout=10.0)
                            if not sz_line:
                                break
                            sz_str = sz_line.strip().split(b";", 1)[0]
                            if not sz_str:
                                continue
                            csz = int(sz_str, 16)
                            if csz == 0:
                                break
                            buf.extend(await asyncio.wait_for(t_reader.readexactly(csz), timeout=10.0))
                            await asyncio.wait_for(t_reader.readexactly(2), timeout=5.0)
                            if not await flush_full(buf):
                                return
                    else:
                        rem = content_len
                        while (rem is None or rem > 0) and not st["closed"]:
                            chunk = await asyncio.wait_for(t_reader.read(MAX_CHUNK if rem is None else min(MAX_CHUNK, rem)), timeout=10.0)
                            if not chunk:
                                break
                            if rem is not None:
                                rem -= len(chunk)
                            buf.extend(chunk)
                            if not await flush_full(buf):
                                return
                    if buf and not st["closed"]:
                        await send(bytes(buf))
                    await cc.send_ctrl(FT_FIN, sid)
                    # Direct over the satellite: DNS + TCP + TLS + request, plus a round trip per redirect.
                    self.stats.add("fetches", 1, cc.key_name)
                    self.stats.add("redirects", redirects)
                    self.stats.add("rtt_saved", 3 + redirects, cc.key_name)
                    return
                finally:
                    try:
                        t_writer.close()
                    except Exception:
                        pass
            raise RuntimeError("too many redirects")
        except Exception as e:
            status = "403 Forbidden" if isinstance(e, PermissionError) else "502 Bad Gateway"
            err = f"HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nsatmux fetch error: {e}\n"
            await send(err.encode("utf-8", errors="replace"))
            await cc.send_ctrl(FT_FIN, sid)
        finally:
            st["closed"] = True
            cc.streams.pop(sid, None)

    # ---------- packet mode ----------
    async def tun_open(self, cc: CarrierConn, payload: bytes):
        if not self.args.tun:
            await cc.send_ctrl(FT_TUN_CONFIG, 0, b'{"error":"packet mode is not enabled on this relay"}')
            return
        try:
            req = json.loads(payload.decode() or "{}")
            if not isinstance(req, dict):
                raise ValueError
        except Exception:
            raise ProtocolError("TUN_OPEN payload is not a JSON object")
        s = self.tun_sessions.get(cc.session_key)
        if s is None:
            if not self.tun_free:
                await cc.send_ctrl(FT_TUN_CONFIG, 0, b'{"error":"address pool exhausted"}')
                return
            s = TunSession(cc.session_key, self.tun_free.pop())
            self.tun_sessions[cc.session_key] = s
            self.tun_by_ip[s.ip.packed] = s
            self.metrics.inc("tun_sessions_created")
            if isinstance(cc.session_key, tuple) and cc.session_key[0] in self.vpns.choice:
                self.vpn_sync()
            if self.args.verbose:
                log(f"[satmux-server] packet session {s.ip} for key={cc.key_name}")
        s.carriers[cc.cid] = cc
        s.empty_since = None
        cc.tun_session = s
        cfg = {
            "ipv4": str(s.ip),
            "prefix": self.tun_net.prefixlen,
            "gateway": str(self.tun_gw),
            "dns": self.args.tun_dns.split(",") if self.args.tun_dns else [],
            "mtu": self.args.tun_mtu,
            "ipv6": None,
            "exit": cc.peer,   # the client's public address: when it moves, the client looks for a nearer relay
        }
        if self.stats_url:
            cfg["stats_url"] = self.stats_url
        await cc.send_ctrl(FT_TUN_CONFIG, 0, json.dumps(cfg, separators=(",", ":")).encode())

    def tun_from_client(self, cc: CarrierConn, pkt: bytes):
        s = cc.tun_session
        if s is None:
            s = self.tun_sessions.get(cc.session_key)
            if s is None:
                self.metrics.inc("tun_drops_no_session")
                return
            s.carriers[cc.cid] = cc
            s.empty_since = None
            cc.tun_session = s
        h = ipv4_header(pkt)
        if not h:
            self.metrics.inc("tun_drops_malformed")
            return
        _ihl, total, _proto, src, dst = h
        if src != s.ip.packed:
            self.metrics.inc("tun_drops_spoofed")
            return
        dst_ip = ipaddress.IPv4Address(dst)
        if dst_ip == self.tun_gw:
            if not self.gateway_allowed(pkt, _ihl, _proto):
                self.metrics.inc("tun_drops_gateway")
                return
        elif not self.policy.ip_allowed(dst_ip) and not (self.vpns.applied_nets and self.vpns.installed(str(s.ip), dst_ip)):
            self.metrics.inc("tun_drops_policy")
            return
        self.metrics.inc("tun_packets_up")
        self.metrics.inc("tun_bytes_up", total)
        self.stats.add("tun_packets_up")
        self.stats.add("tun_bytes_up", total, cc.key_name)
        self.tun_backend.send(pkt[:total])

    def gateway_allowed(self, pkt: bytes, ihl: int, proto: int) -> bool:
        """The relay itself, as seen through the tunnel, offers only ping and the stats page: a stolen
        device key must not reach SSH or anything else listening on the relay host."""
        if proto == 1:
            return len(pkt) > ihl and pkt[ihl] == 8          # ICMP echo request
        if proto == 6 and self.stats_url and len(pkt) >= ihl + 4:
            return struct.unpack("!H", pkt[ihl + 2:ihl + 4])[0] == self.args.health_port
        return False

    def tun_deliver(self, pkt: bytes):
        h = ipv4_header(pkt)
        if not h:
            return
        s = self.tun_by_ip.get(h[4])
        if s is None or not s.carriers:
            self.metrics.inc("tun_drops_no_session")
            return
        live = sorted(s.carriers)
        cc = s.carriers[live[flow_hash(pkt) % len(live)]]
        if cc.buffered() > self.args.tun_queue_bytes:
            # A full carrier means the satellite link is the bottleneck: drop like a router queue
            # would, so the device's own TCP sees congestion instead of growing latency.
            self.metrics.inc("tun_drops_queue")
            self.stats.add("drops")
            return
        if cc.send_nowait(frame(FT_IP, 0, pkt)):
            self.metrics.inc("tun_packets_down")
            self.metrics.inc("tun_bytes_down", len(pkt))
            self.stats.add("tun_packets_down")
            self.stats.add("tun_bytes_down", len(pkt), cc.key_name)

    def drop_tun_session(self, s: TunSession):
        self.tun_sessions.pop(s.key, None)
        self.tun_by_ip.pop(s.ip.packed, None)
        self.tun_free.append(s.ip)
        self.metrics.inc("tun_sessions_expired")
        if str(s.ip) in self.vpns.applied:
            self.vpn_sync()


async def run_server(args):
    psk_hex = args.psk_hex or os.environ.get("SATMUX_PSK", os.environ.get("ORB_MUX_PSK", ""))
    keyring = Keyring(args.keyring, psk_hex)
    if not args.cert or not args.key:
        if not args.state_dir:
            sys.exit("TLS needs --cert and --key (or --state-dir to generate them): see `satmux.py keygen`")
        args.cert, args.key = ensure_cert(args.state_dir)
    if args.pair:
        parse_pair_spec(args.pair)   # ValueError: refused before anything starts
    server = Server(args, keyring)
    await server.start()
    if args.pair:
        start_pairing(args, server.cert_hash)
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop.set)
        except (NotImplementedError, RuntimeError):
            pass
    try:
        loop.add_signal_handler(signal.SIGHUP, server.reload_keys)
    except (NotImplementedError, RuntimeError, AttributeError):
        pass
    await stop.wait()
    log("[satmux-server] shutting down")
    await server.shutdown()


# ======================== key / cert tooling ========================

def ensure_cert(state_dir: str):
    os.makedirs(state_dir, exist_ok=True)
    cert, key = os.path.join(state_dir, "cert.pem"), os.path.join(state_dir, "key.pem")
    if not (os.path.exists(cert) and os.path.exists(key)):
        if not shutil.which("openssl"):
            sys.exit("openssl is needed once to create the relay certificate")
        try:
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                 "-keyout", key, "-out", cert, "-days", "3650", "-subj", "/CN=localhost"],
                check=True, capture_output=True)
        except subprocess.CalledProcessError:   # LibreSSL (macOS): two steps
            subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key],
                           check=True, capture_output=True)
            subprocess.run(["openssl", "req", "-x509", "-new", "-key", key, "-out", cert, "-days", "3650",
                            "-subj", "/CN=localhost"], check=True, capture_output=True)
        os.chmod(key, 0o600)
        log(f"[satmux] created relay certificate {cert}")
    return cert, key


DEVICES_FILE = "devices.txt"


def _read_lines_file(path: str) -> dict:
    """name -> (hex, rest) for 'name hex [rest]' files (keyring.txt, devices.txt)."""
    out = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                parts = line.split(None, 2)
                if parts and not parts[0].startswith("#") and len(parts) >= 2:
                    out[parts[0]] = (parts[1], parts[2].strip() if len(parts) > 2 else "")
    return out


def _append_line(path: str, line: str):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a") as f:
        f.write(line)


def _set_keyring_key(ring: str, name: str, psk_hex: str):
    """Replace one key in the keyring (keeps its options, e.g. expires=)."""
    with open(ring, encoding="utf-8") as f:
        lines = f.readlines()
    out = []
    for line in lines:
        parts = line.split(None, 2)
        if parts and parts[0] == name:
            line = " ".join([name, psk_hex] + parts[2:]).rstrip("\n") + "\n"
        out.append(line)
    tmp = ring + ".new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.writelines(out)
    os.replace(tmp, ring)


def _relay_args(values) -> list:
    out = []
    for v in values or ():
        r = _parse_relay(v)
        out.append((r["host"], r["port"], r["pin"].hex()))
    return out


def cmd_keygen(args):
    """Create (or reuse) the relay certificate, add a device key, print the client profile.
    With --host the device gets a device key (kept in devices.txt) and this relay's keyring holds
    only the key derived for its name (--relay-name, default --host); other relays (--relay) get
    their own derived keys from `derive-keyring`. Without --host: a plain shared key, as before."""
    cert, _key = ensure_cert(args.state_dir)
    ring = os.path.join(args.state_dir, "keyring.txt")
    devices = os.path.join(args.state_dir, DEVICES_FILE)
    if args.name in _read_lines_file(ring) or args.name in _read_lines_file(devices):
        sys.exit(f"key '{args.name}' already exists in {args.state_dir}; pick another --name (rotation keeps both)")
    master = secrets.token_hex(32)
    derive = bool(args.host) and not args.no_derive
    relay_name = (args.relay_name or args.host).strip().lower().rstrip(".")
    psk = relay_key(bytes.fromhex(master), relay_name).hex() if derive else master
    _append_line(ring, f"{args.name} {psk}" + (f" expires={args.expires}" if args.expires else "") + "\n")
    if derive:
        _append_line(devices, f"{args.name} {master} relay={relay_name}\n")
    pin = cert_pin_from_pem(cert).hex()
    print(f"keyring: {ring} (key '{args.name}' added; send SIGHUP to a running server to load it)")
    print(f"pin:     {pin}")
    if derive:
        print(f"device:  {devices} (device key; this relay holds only the key derived for {relay_name})")
    else:
        print(f"psk:     {psk}")
    if args.host:
        print("profile:", make_profile_uri(args.host, args.port, master, pin, args.name, proto=V5_VERSION,
                                           alt_ports=args.alt_port or (), relays=_relay_args(args.relay), kd=derive))


def cmd_profile(args):
    """Print the profile of an existing key, e.g. after the relay moved to a new address or port.
    Same key and pin. For a device key (devices.txt) the relay's key is derived from the host name:
    when the name changes, this relay's keyring entry is re-derived and older profiles of that
    device stop working here."""
    cert = os.path.join(args.state_dir, "cert.pem")
    ring = os.path.join(args.state_dir, "keyring.txt")
    keys = _read_lines_file(ring)
    if args.name not in keys:
        sys.exit(f"no key named '{args.name}' in {ring} (have: {', '.join(sorted(keys)) or 'none'})")
    pin = cert_pin_from_pem(cert).hex()
    device = _read_lines_file(os.path.join(args.state_dir, DEVICES_FILE)).get(args.name)
    if device is None:
        print(make_profile_uri(args.host, args.port, keys[args.name][0], pin, args.name, proto=args.proto,
                               alt_ports=args.alt_port or (), relays=_relay_args(args.relay)))
        return
    master = device[0]
    want = relay_key(bytes.fromhex(master), args.host).hex()
    if keys[args.name][0] != want:
        _set_keyring_key(ring, args.name, want)
        print(f"note: relay name is now {args.host.lower()}: re-derived '{args.name}' in {ring} "
              "(reload the relay; older profiles of this device stop working here)", file=sys.stderr)
    print(make_profile_uri(args.host, args.port, master, pin, args.name, proto=args.proto,
                           alt_ports=args.alt_port or (), relays=_relay_args(args.relay), kd=True))


def cmd_derive_keyring(args):
    """Keyring for another relay (e.g. a cloud relay named sg.relay.example.com): each device's key
    derived for that name. The device keys stay here; the other relay gets only these lines."""
    devices = _read_lines_file(os.path.join(args.state_dir, DEVICES_FILE))
    if not devices:
        sys.exit(f"no device keys in {os.path.join(args.state_dir, DEVICES_FILE)}")
    for name, (master, _rest) in sorted(devices.items()):
        print(f"{name} {relay_key(bytes.fromhex(master), args.relay_name).hex()}")


def cmd_region_bundle(args):
    """Everything one cloud relay needs, as JSON: its long-lived certificate and key (made once and
    kept under regions/<name>/, so its pin in device profiles never changes across VMs) and the
    keyring of each device key derived for its name. The device keys themselves stay here."""
    name = args.relay_name.strip().lower().rstrip(".")
    if not re.match(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$", name):
        sys.exit(f"not a relay name: {name}")
    devices = _read_lines_file(os.path.join(args.state_dir, DEVICES_FILE))
    if not devices:
        sys.exit(f"no device keys in {os.path.join(args.state_dir, DEVICES_FILE)} (keygen --host makes them)")
    import contextlib
    with contextlib.redirect_stdout(sys.stderr):   # stdout carries only the JSON
        cert, key = ensure_cert(os.path.join(args.state_dir, "regions", name))
    with open(cert, encoding="ascii") as f:
        cert_pem = f.read()
    with open(key, encoding="ascii") as f:
        key_pem = f.read()
    keyring = "".join(f"{n} {relay_key(bytes.fromhex(m), name).hex()}\n" for n, (m, _r) in sorted(devices.items()))
    print(json.dumps({"name": name, "pin": cert_pin_from_pem(cert).hex(), "cert": cert_pem, "key": key_pem,
                      "keyring": keyring}))


def cmd_pin(args):
    print(cert_pin_from_pem(args.cert).hex())


# ======================== CLIENT (stream mode, laptop) ========================

async def probe_relay(ep: dict, ports, proto: int, timeout: float = 8.0):
    """Milliseconds for TCP + TLS to a relay with the right certificate, trying its ports in turn;
    None when none answers (or the pin does not match: a proxy or an imposter)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    ctx.set_alpn_protocols([V5_ALPN if proto == V5_VERSION else V4_ALPN])
    for port in ports:
        t0 = time.monotonic()
        try:
            _r, w = await asyncio.wait_for(asyncio.open_connection(ep["host"], port, ssl=ctx), timeout)
        except (OSError, asyncio.TimeoutError, ssl.SSLError):
            continue
        ms = (time.monotonic() - t0) * 1000
        der = w.get_extra_info("ssl_object").getpeercert(binary_form=True)
        w.close()
        if der and hashlib.sha256(der).digest() == ep["pin"]:
            return ms, port
    return None, None


async def choose_relay(endpoints, alt_ports, proto) -> dict:
    """The relay that answers fastest. Exits when none answers."""
    async def one(ep):
        ports = [ep["port"]] + [p for p in alt_ports if p != ep["port"]]
        return ep, *(await probe_relay(ep, ports, proto))
    results = await asyncio.gather(*(one(ep) for ep in endpoints))
    for ep, ms, port in results:
        log(f"[satmux-client] relay {ep['host']}: " + (f"{ms:.0f} ms (port {port})" if ms is not None else "no answer"))
    live = [(ms, ep, port) for ep, ms, port in results if ms is not None]
    if not live:
        sys.exit("satmux: no relay in the profile answered")
    ms, ep, port = min(live, key=lambda t: t[0])
    log(f"[satmux-client] using relay {ep['host']}:{port}")
    return dict(ep, port=port)



async def run_client(args):
    psk_hex = args.psk_hex or os.environ.get("SATMUX_PSK", os.environ.get("ORB_MUX_PSK", ""))
    server_host, server_port, pin = args.host, args.port, bytes.fromhex(args.pin) if args.pin else b""
    if args.profile:
        prof = parse_profile_uri(args.profile)
        args.proto = prof["proto"] if args.proto is None else args.proto
        alt_ports = prof["alt_ports"]
        endpoints = profile_endpoints(prof)
        if len(endpoints) > 1:
            ep = await choose_relay(endpoints, alt_ports, args.proto)
        else:
            ep = endpoints[0]
        server_host, server_port, pin, psk = ep["host"], ep["port"], ep["pin"], ep["psk"]
    else:
        if not psk_hex:
            sys.exit("Missing --psk-hex / SATMUX_PSK (or --profile)")
        psk = bytes.fromhex(psk_hex)
    if not args.profile:
        alt_ports = []
    legacy = args.legacy
    if not legacy and len(pin) != 32:
        sys.exit("carrier v4 needs the relay's certificate --pin (printed by the server and `satmux.py keygen`); "
                 "use --legacy only against an old v3 relay")
    num_carriers, socks_port, http_port, fast_port = args.carriers, args.socks_port, args.http_port, args.fast_port
    gh_sock = args.gh_sock
    verified_tls = ssl.create_default_context()
    carrier_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    carrier_tls.minimum_version = ssl.TLSVersion.TLSv1_3
    carrier_tls.check_hostname = False
    carrier_tls.verify_mode = ssl.CERT_NONE   # the relay certificate is pinned below instead
    proto = args.proto or V4_VERSION
    carrier_tls.set_alpn_protocols([V5_ALPN if proto == V5_VERSION else V4_ALPN])
    # v5 looks like an HTTPS client: send the relay's name (SNI) when it has one, so a cabin proxy
    # that routes port 443 by name forwards the connection. The relay ignores it.
    try:
        ipaddress.ip_address(server_host)
        sni = ""
    except ValueError:
        sni = server_host if proto == V5_VERSION else ""
    ports = [server_port] + [p for p in alt_ports if p != server_port]
    # --bind-iface: carriers are spread over several uplinks (e.g. two cabin Wi-Fi interfaces, one
    # paid seat each); the relay recombines them. An uplink whose dial fails rests a while and its
    # carriers go to the others.
    uplinks = [u.strip() for u in (getattr(args, "bind_iface", "") or "").split(",") if u.strip()]
    uplink_rest: dict = {}      # iface -> monotonic time until which it is not dialled
    uplink_of: dict = {}        # carrier idx -> iface

    counters = {"opens": 0, "rtt_saved": 0}   # since start; the router page keeps the daily totals

    def pick_uplink(idx: int):
        if not uplinks:
            return None
        now = time.monotonic()
        healthy = [u for u in uplinks if uplink_rest.get(u, 0) <= now] or uplinks
        # keep each slot on "its" uplink while that is healthy, so carriers split evenly
        want = uplinks[idx % len(uplinks)]
        return want if want in healthy else healthy[idx % len(healthy)]

    async def dial(host: str, port: int, iface, **kw):
        if not iface:
            return await asyncio.open_connection(host, port, **kw)
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_STREAM)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, 25, iface.encode())   # SO_BINDTODEVICE (Linux)
            sock.setblocking(False)
            await loop.sock_connect(sock, infos[0][4])
        except BaseException:
            sock.close()
            raise
        return await asyncio.open_connection(sock=sock, **kw)
    port_idx = 0
    carriers = {}
    sess_id = os.urandom(16)
    rr = 0
    ping_interval = 12.0

    def pick_carrier():
        nonlocal rr
        live = [c for c in carriers.values() if c.alive and not c.writer.is_closing()]
        if not live:
            return None

        def score(c):
            ld = c.current_load()
            busy_bucket = 0 if ld < 4096 else (1 if ld < 65536 else 2)
            return (busy_bucket, c.inflight_opens, int(ld // 4096), c.buffered(), (c.cid + rr) % 97)
        live.sort(key=score)
        rr = (rr + 1) % 97
        return live[0]

    async def connect_carrier(idx: int) -> CarrierConn:
        nonlocal ping_interval, port_idx
        port = ports[port_idx]
        iface = pick_uplink(idx)
        try:
            if legacy:
                reader, writer = await asyncio.wait_for(dial(server_host, server_port, iface), timeout=12.0)
            else:
                reader, writer = await asyncio.wait_for(
                    dial(server_host, port, iface, ssl=carrier_tls, server_hostname=sni), timeout=20.0)
            if iface:
                if uplink_rest.pop(iface, None) is not None:
                    log(f"[satmux-client] uplink {iface} is back")
                uplink_of[idx] = iface
        except (OSError, asyncio.TimeoutError, ssl.SSLError):
            if iface and uplink_rest.get(iface, 0) <= time.monotonic():
                uplink_rest[iface] = time.monotonic() + 15
                log(f"[satmux-client] uplink {iface} did not reach the relay; resting it 15 s")
            if len(ports) > 1 and ports[port_idx] == port:
                port_idx = (port_idx + 1) % len(ports)
                log(f"[satmux-client] port {port} did not connect; trying {ports[port_idx]} next")
            raise
        sock = writer.get_extra_info("socket")
        if sock:
            tune_socket(sock, mss=1280)
        try:
            if legacy:
                nonce = await asyncio.wait_for(reader.readexactly(32), timeout=10.0)
                writer.write(sess_id + hmac.new(psk, b"ORB-MUX-V3" + nonce + sess_id, hashlib.sha256).digest())
                await writer.drain()
                smac = await asyncio.wait_for(reader.readexactly(32), timeout=10.0)
                if not hmac.compare_digest(smac, hmac.new(psk, b"ORB-MUX-V3-OK" + nonce + sess_id, hashlib.sha256).digest()):
                    raise RuntimeError("bad server HMAC")
                c2s, s2c = v3_keys(psk, nonce, sess_id)
                return CarrierConn(idx, reader, writer, False, c2s, s2c, version=3)
            der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
            cert_hash = hashlib.sha256(der).digest()
            if not hmac.compare_digest(cert_hash, pin):
                if len(ports) > 1 and ports[port_idx] == port:   # e.g. a cabin proxy on 443: try the next port
                    port_idx = (port_idx + 1) % len(ports)
                raise RuntimeError(f"relay certificate on port {port} does not match the pin (wrong relay or interception)")
            if proto == V5_VERSION:
                hello, cnonce = v5_client_hello(psk, 0, sess_id, cert_hash)
                writer.write(hello)
                await writer.drain()
                smac = await asyncio.wait_for(reader.readexactly(34), timeout=10.0)
                if smac.startswith(b"HTTP/"):
                    raise RuntimeError("relay refused the key (revoked or wrong key, or this computer's clock "
                                       "is more than 5 minutes off)")
                expected = v5_server_mac(psk, cnonce, sess_id, cert_hash)
            else:
                head = await asyncio.wait_for(reader.readexactly(36), timeout=10.0)
                if head[:4] != V4_MAGIC:
                    raise RuntimeError("not a satmux v4 relay")
                nonce = head[4:]
                writer.write(V4_MAGIC + bytes([V4_VERSION, 0]) + sess_id + v4_client_mac(psk, nonce, 0, sess_id, cert_hash))
                await writer.drain()
                smac = await asyncio.wait_for(reader.readexactly(34), timeout=10.0)
                expected = v4_server_mac(psk, nonce, sess_id, cert_hash)
            if not hmac.compare_digest(smac[:32], expected):
                raise RuntimeError("bad server HMAC")
            info = json.loads(await reader.readexactly(struct.unpack("!H", smac[32:])[0]) or b"{}")
            ping_interval = float(min(max(info.get("ping_interval", 12), 5), 60))
            return CarrierConn(idx, reader, writer, False, version=4)
        except Exception:
            writer.close()
            raise

    async def maintain_carrier(idx: int):
        backoff = 1.0
        while True:
            cc = None
            try:
                cc = await connect_carrier(idx)
                carriers[idx] = cc
                backoff = 1.0
                log(f"[satmux-client] carrier #{idx} ready v{cc.version} "
                    f"(warm pool {len([c for c in carriers.values() if c.alive])}/{num_carriers})")
                while cc.alive:
                    ftype, sid, payload = await cc.read_frame()
                    cc.record_bytes(HDR_LEN + len(payload))
                    if ftype == FT_PONG:
                        if len(payload) == 8:
                            cc.rtt_ms = (time.time() - struct.unpack("!d", payload)[0]) * 1000.0
                            cc.rtt_measured = True
                        continue
                    if ftype == FT_PING:
                        await cc.send_ctrl(FT_PONG, 0, payload[:64])
                        continue
                    if ftype == FT_GOAWAY:
                        log(f"[satmux-client] carrier #{idx}: relay says goaway {payload[:200].decode(errors='replace')}")
                        break
                    st = cc.streams.get(sid)
                    if not st or st["closed"]:
                        continue
                    if not st.get("got_first_byte"):
                        st["got_first_byte"] = True
                        cc.inflight_opens = max(0, cc.inflight_opens - 1)
                    if ftype in (FT_DATA_RAW, FT_DATA_ZLIB, FT_DATA_ENC):
                        st["writer"].write(cc.decode_data(ftype, payload, 4 << 20))
                        if st["writer"].transport.get_write_buffer_size() > 262144:
                            await st["writer"].drain()
                    elif ftype in (FT_FIN, FT_RST):
                        st["closed"] = True
                        cc.streams.pop(sid, None)
                        try:
                            st["writer"].close()
                        except Exception:
                            pass
            except Exception as e:
                if args.verbose:
                    log(f"[satmux-client] carrier #{idx} down: {e}")
            finally:
                carriers.pop(idx, None)
                if cc:
                    await cc.close_all()
                await asyncio.sleep(backoff)
                backoff = min(backoff * 1.5, 5.0)

    async def drop_carrier(idx, why):
        cc = carriers.get(idx)
        if cc is None or not cc.alive:
            return
        log(f"[satmux-client] carrier #{idx} closed: {why}")
        await cc.close_all()   # its streams end at once (apps retry); the slot redials elsewhere
        try:
            cc.writer.close()
        except Exception:
            pass

    async def keepalive_loop():
        while True:
            await asyncio.sleep(ping_interval)
            now_b = struct.pack("!d", time.time())
            silent_after = max(3 * ping_interval, 30.0)
            for idx, cc in list(carriers.items()):
                if not cc.alive:
                    continue
                if time.monotonic() - cc.last_rx > silent_after:   # a stalled link rarely resets
                    await drop_carrier(idx, f"silent for {silent_after:.0f} s")
                    continue
                await cc.send_ctrl(FT_PING, 0, now_b)

    async def uplink_watch():
        """--bind-iface: an uplink whose interface goes down (Wi-Fi lost, cable pulled) gets its
        carriers closed right away instead of after the silence timeout."""
        while uplinks:
            await asyncio.sleep(1.0)
            for iface in uplinks:
                try:
                    with open(f"/sys/class/net/{iface}/operstate", encoding="ascii") as f:
                        state = f.read().strip()
                except OSError:
                    state = "missing"
                if state in ("up", "unknown"):
                    continue
                if uplink_rest.get(iface, 0) <= time.monotonic():
                    log(f"[satmux-client] uplink {iface} is {state}")
                uplink_rest[iface] = time.monotonic() + 5
                for idx in [i for i, u in uplink_of.items() if u == iface and i in carriers]:
                    uplink_of.pop(idx, None)
                    await drop_carrier(idx, f"uplink {iface} {state}")
            # Back to an even split: a carrier dialled on another uplink while its own was resting
            # goes home once that uplink is healthy again, if it carries no stream right now.
            now = time.monotonic()
            for idx, cc in list(carriers.items()):
                home = uplinks[idx % len(uplinks)] if uplinks else None
                if (home and uplink_of.get(idx) not in (None, home) and uplink_rest.get(home, 0) <= now
                        and cc.alive and not cc.streams):
                    uplink_of.pop(idx, None)
                    await drop_carrier(idx, f"moving back to uplink {home}")
                    break   # one per second: no burst of redials

    async def wait_carrier():
        t0 = time.time()
        cc = pick_carrier()
        while cc is None and time.time() - t0 < 8.0:
            await asyncio.sleep(0.05)
            cc = pick_carrier()
        return cc

    async def open_optimistic(host: str, port: int, local_writer):
        cc = await wait_carrier()
        if cc is None:
            return None, None, None
        # round trips this open skips over the satellite: the connect (OPEN rides with the first
        # bytes), plus the DNS lookup when the relay resolves the name (same estimate as the relay)
        counters["opens"] += 1
        counters["rtt_saved"] += 1 if is_ip_literal(host) else 2
        sid = cc.next_sid
        cc.next_sid += 1
        st = {"writer": local_writer, "closed": False, "got_first_byte": False, "port": port}
        cc.streams[sid] = st
        cc.inflight_opens += 1
        if not await cc.send_ctrl(FT_OPEN, sid, host.encode("utf-8") + b"\x00" + struct.pack("!H", port)):
            cc.streams.pop(sid, None)
            cc.inflight_opens = max(0, cc.inflight_opens - 1)
            return None, None, None
        return cc, sid, st

    async def pump_local(cc, sid, st, local_reader):
        zc = StreamCompression(st.get("port", 0))
        first = True
        try:
            while cc.alive and not st["closed"]:
                data = await local_reader.read(MAX_CHUNK)
                if not data:
                    await cc.send_ctrl(FT_FIN, sid)
                    break
                if first:
                    zc.first(data)
                    first = False
                buf = cc.pack_data(sid, data, level=zc.level)
                zc.sent(buf)
                if not await cc.send_raw(buf):
                    break
        except Exception:
            await cc.send_ctrl(FT_RST, sid)

    async def abort(cc, sid, st, writer):
        if cc and sid and st and not st["closed"]:
            st["closed"] = True
            cc.streams.pop(sid, None)
            await cc.send_ctrl(FT_RST, sid)
        try:
            writer.close()
        except Exception:
            pass

    async def handle_socks5(reader, writer):
        cc = sid = st = None
        try:
            ver, nmethods = await reader.readexactly(2)
            if ver != 5:
                writer.close()
                return
            await reader.readexactly(nmethods)
            writer.write(b"\x05\x00")
            await writer.drain()
            ver, cmd, _, atyp = await reader.readexactly(4)
            if cmd != 1:
                writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                writer.close()
                return
            if atyp == 1:
                host = socket.inet_ntoa(await reader.readexactly(4))
            elif atyp == 3:
                dlen = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(dlen)).decode("utf-8")
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
            else:
                writer.close()
                return
            port = struct.unpack("!H", await reader.readexactly(2))[0]
            cc, sid, st = await open_optimistic(host, port, writer)
            if not cc:
                writer.write(b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                writer.close()
                return
            writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            await pump_local(cc, sid, st, reader)
        except Exception:
            await abort(cc, sid, st, writer)

    async def handle_transparent(reader, writer):
        """Router mode: TCP from the LAN redirected here (iptables/nft REDIRECT); the original
        destination comes from SO_ORIGINAL_DST and is opened 0-RTT like a SOCKS CONNECT."""
        cc = sid = st = None
        try:
            sock = writer.get_extra_info("socket")
            dst = sock.getsockopt(socket.SOL_IP, 80, 16)   # SO_ORIGINAL_DST -> struct sockaddr_in
            port = struct.unpack("!H", dst[2:4])[0]
            host = socket.inet_ntoa(dst[4:8])
            cc, sid, st = await open_optimistic(host, port, writer)
            if not cc:
                writer.close()
                return
            await pump_local(cc, sid, st, reader)
        except Exception:
            await abort(cc, sid, st, writer)

    async def handle_http(reader, writer):
        cc = sid = st = None
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=10.0)
            parts = line.decode("latin-1").strip().split(" ")
            if len(parts) < 3:
                writer.close()
                return
            method, target, proto = parts[0], parts[1], parts[2]
            headers = []
            while True:
                hl = await reader.readline()
                if hl in (b"\r\n", b"\n", b""):
                    break
                headers.append(hl)
            if method.upper() == "CONNECT":
                host, pstr = target.rsplit(":", 1) if ":" in target else (target, "443")
                cc, sid, st = await open_optimistic(host.strip("[]"), int(pstr), writer)
                if not cc:
                    writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                    await writer.drain()
                    writer.close()
                    return
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                await pump_local(cc, sid, st, reader)
            else:
                if target.startswith("http://"):
                    rest = target[7:]
                    sl = rest.find("/")
                    hostport = rest if sl == -1 else rest[:sl]
                    path = "/" if sl == -1 else rest[sl:]
                else:
                    hostport, path = "", target
                    for h in headers:
                        if h.lower().startswith(b"host:"):
                            hostport = h.split(b":", 1)[1].strip().decode("latin-1")
                            break
                host, pstr = hostport.rsplit(":", 1) if ":" in hostport else (hostport, "80")
                cc, sid, st = await open_optimistic(host, int(pstr), writer)
                if not cc:
                    writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                    await writer.drain()
                    writer.close()
                    return
                rebuilt = f"{method} {path} {proto}\r\n".encode("latin-1") + b"".join(
                    h for h in headers if not h.lower().startswith(b"proxy-")) + b"\r\n"
                await cc.send_raw(cc.pack_data(sid, rebuilt, level=6))
                await pump_local(cc, sid, st, reader)
        except Exception:
            await abort(cc, sid, st, writer)

    async def handle_fast_1rtt(reader, writer):
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=10.0)
            parts = line.decode("latin-1").strip().split(" ")
            if len(parts) < 2:
                writer.close()
                return
            method, raw_target = parts[0].upper(), parts[1]
            hdrs = []
            while True:
                hl = await reader.readline()
                if hl in (b"\r\n", b"\n", b""):
                    break
                hdrs.append(hl.decode("latin-1").strip())
            url = raw_target.lstrip("/")
            if not (url.startswith("https://") or url.startswith("http://")):
                writer.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\nPass /https://<host>/<path>\n")
                await writer.drain()
                writer.close()
                return
            cc = await wait_carrier()
            if cc is None:
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\nNo warm carrier\n")
                await writer.drain()
                writer.close()
                return
            sid = cc.next_sid
            cc.next_sid += 1
            done_ev = asyncio.Event()

            class NotifyWriter:
                def write(self, data):
                    writer.write(data)

                @property
                def transport(self):
                    return writer.transport

                async def drain(self):
                    await writer.drain()

                def can_write_eof(self):
                    return False

                def close(self):
                    try:
                        if writer.can_write_eof():
                            writer.write_eof()
                    except Exception:
                        pass
                    try:
                        writer.close()
                    except Exception:
                        pass
                    done_ev.set()

            cc.streams[sid] = {"writer": NotifyWriter(), "closed": False, "got_first_byte": False, "port": 80}
            cc.inflight_opens += 1
            if not await cc.send_raw(cc.pack_fetch(sid, "\n".join([method, url] + hdrs).encode("utf-8"))):
                cc.streams.pop(sid, None)
                cc.inflight_opens = max(0, cc.inflight_opens - 1)
                writer.close()
                return
            await asyncio.wait_for(done_ev.wait(), timeout=60.0)
        except Exception:
            try:
                writer.close()
            except Exception:
                pass

    async def handle_gh_unix_tls(reader, writer):
        """Verified-TLS Unix socket bridge for `gh` (`gh config set http_unix_socket ...`): Go binaries
        ignore macOS proxies, so gh talks plain HTTP to this socket and TLS is done here, end to end,
        over the SOCKS5 tunnel."""
        up_writer = None
        try:
            head_buf = bytearray()
            while b"\r\n\r\n" not in head_buf:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=10.0)
                if not chunk or len(head_buf) > 65536:
                    writer.close()
                    return
                head_buf.extend(chunk)
            sep = head_buf.index(b"\r\n\r\n") + 4
            hdr_block, extra_body = bytes(head_buf[:sep]), bytes(head_buf[sep:])
            host = "api.github.com"
            for hl in hdr_block.split(b"\r\n")[1:]:
                if hl.lower().startswith(b"host:"):
                    host = hl.split(b":", 1)[1].strip().decode("latin-1")
                    break
            hostname, port_s = host.rsplit(":", 1) if ":" in host else (host, "443")
            port = int(port_s)

            def connect_socks_sync():
                s = socket.create_connection(("127.0.0.1", socks_port), timeout=5.0)
                s.sendall(b"\x05\x01\x00")
                if s.recv(2) != b"\x05\x00":
                    s.close()
                    raise RuntimeError("SOCKS5 auth failed")
                hb = hostname.encode("utf-8")
                s.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack("!H", port))
                rep = s.recv(10)
                if len(rep) < 2 or rep[1] != 0:
                    s.close()
                    raise RuntimeError("SOCKS5 connect failed")
                s.setblocking(False)
                return s

            raw_sock = await asyncio.get_running_loop().run_in_executor(None, connect_socks_sync)
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(sock=raw_sock, ssl=verified_tls, server_hostname=hostname), timeout=15.0)
            lines = hdr_block[:-4].split(b"\r\n")
            rebuilt = [lines[0]] + [ln for ln in lines[1:] if not ln.lower().startswith(b"connection:")]
            up_writer.write(b"\r\n".join(rebuilt) + b"\r\nConnection: close\r\n\r\n")
            if extra_body:
                up_writer.write(extra_body)
            await up_writer.drain()

            async def c2u():
                try:
                    while True:
                        d = await reader.read(MAX_CHUNK)
                        if not d:
                            break
                        up_writer.write(d)
                        await up_writer.drain()
                except Exception:
                    pass

            async def u2c():
                try:
                    while True:
                        d = await up_reader.read(MAX_CHUNK)
                        if not d:
                            break
                        writer.write(d)
                        await writer.drain()
                except Exception:
                    pass
                finally:
                    try:
                        if writer.can_write_eof():
                            writer.write_eof()
                    except Exception:
                        pass
                    try:
                        writer.close()
                    except Exception:
                        pass

            t_c2u = asyncio.create_task(c2u())
            await u2c()
            t_c2u.cancel()
        except Exception:
            try:
                writer.close()
            except Exception:
                pass
        finally:
            if up_writer:
                try:
                    up_writer.close()
                except Exception:
                    pass

    for i in range(num_carriers):
        asyncio.create_task(maintain_carrier(i + 1))
    asyncio.create_task(keepalive_loop())
    asyncio.create_task(uplink_watch())

    async def status_writer(path: str):
        """--status-file: the client's state as JSON every 2 s (the router page reads it)."""
        while True:
            rtts = sorted(c.rtt_ms for c in carriers.values() if c.alive and c.rtt_measured)
            now = time.monotonic()
            per = {u: {"carriers": 0, "resting_s": max(0, int(uplink_rest.get(u, 0) - now))} for u in uplinks}
            ready = 0
            for idx, cc in carriers.items():
                if cc.alive:
                    ready += 1
                    u = uplink_of.get(idx)
                    if u in per:
                        per[u]["carriers"] += 1
            doc = {"version": __version__, "relay": server_host, "port": ports[port_idx], "carriers": ready,
                   "wanted": num_carriers, "streams": sum(len(c.streams) for c in carriers.values()),
                   "uplinks": per, "time": int(time.time()),
                   "rtt_ms": round(rtts[len(rtts) // 2], 1) if rtts else None,
                   "opens": counters["opens"], "rtt_saved": counters["rtt_saved"]}
            try:
                tmp = path + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(doc, f)
                os.replace(tmp, path)
            except OSError:
                pass
            await asyncio.sleep(2)
    if getattr(args, "status_file", ""):
        asyncio.create_task(status_writer(args.status_file))

    if gh_sock:
        try:
            os.unlink(gh_sock)
        except FileNotFoundError:
            pass
    bind = args.listen
    socks_srv = await asyncio.start_server(handle_socks5, bind, socks_port)
    http_srv = await asyncio.start_server(handle_http, bind, http_port)
    fast_srv = await asyncio.start_server(handle_fast_1rtt, bind, fast_port)
    servers = [socks_srv, http_srv, fast_srv]
    tport = getattr(args, "transparent_port", 0)
    if tport:
        servers.append(await asyncio.start_server(handle_transparent, getattr(args, "transparent_listen", "0.0.0.0"), tport))
        log(f"[satmux-client] transparent TCP on :{tport} (redirect LAN TCP here)")
    if uplinks:
        log(f"[satmux-client] carriers spread over uplinks {', '.join(uplinks)}")
    if gh_sock:
        old = os.umask(0o177)
        try:
            servers.append(await asyncio.start_unix_server(handle_gh_unix_tls, gh_sock))
        finally:
            os.umask(old)
        os.chmod(gh_sock, 0o600)
    log(f"[satmux-client {__version__}] SOCKS5={bind}:{socks_port} (0-RTT) | HTTP={bind}:{http_port} (0-RTT) | "
        f"1-RTT-Gate={bind}:{fast_port} | GH-TLS={gh_sock or '-'} -> {server_host}:{server_port} "
        f"({num_carriers} carriers, {'LEGACY v3' if legacy else 'v4 TLS'})")
    await asyncio.gather(*(s.serve_forever() for s in servers))


# ======================== stats page ========================

# Served on the health port (/ and /stats), on the TUN gateway for VPN clients, and as http://stats.satmux/
# through the laptop client. Self-contained: no external scripts, data from stats.json.
STATS_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>satmux relay</title>
<style>
:root{color-scheme:light;--plane:#f9f9f9;--surface:#fff;--ink:#191919;--ink2:#666;--grid:#e7e7e7;--axis:#c2c2c2;
--ring:rgba(11,11,11,.10);--s1:#257de0;--s2:#f47230}
@media (prefers-color-scheme:dark){:root:where(:not([data-theme="light"])){color-scheme:dark;--plane:#0b0b0b;--surface:#191919;
--ink:#efefef;--ink2:#9c9c9c;--grid:#303030;--axis:#474747;--ring:rgba(255,255,255,.10);--s1:#338ced;--s2:#e76624}}
:root[data-theme="dark"]{color-scheme:dark;--plane:#0b0b0b;--surface:#191919;--ink:#efefef;--ink2:#9c9c9c;--grid:#303030;
--axis:#474747;--ring:rgba(255,255,255,.10);--s1:#338ced;--s2:#e76624}
*{box-sizing:border-box}
body{margin:0;background:var(--plane);color:var(--ink);font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1100px;margin:0 auto;padding:20px 16px 40px}
header{display:flex;flex-wrap:wrap;align-items:baseline;gap:4px 14px}
h1{font-size:20px;margin:0}
.sub{color:var(--ink2);font-size:13px}
.filters{display:flex;gap:6px;margin:16px 0}
.filters button{font:inherit;font-size:13px;padding:5px 12px;border-radius:8px;border:1px solid var(--ring);
background:var(--surface);color:var(--ink);cursor:pointer}
.filters button[aria-pressed="true"]{font-weight:700;border-color:var(--ink2)}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:12px}
.tile,.card{background:var(--surface);border:1px solid var(--ring);border-radius:12px}
.tile{padding:14px}
.tile .label{color:var(--ink2);font-size:13px}
.tile .value{font-size:26px;font-weight:600;margin:2px 0}
.card{padding:16px;margin-top:16px}
.card h2{font-size:15px;margin:0}
.card>.sub{margin:2px 0 8px}
.legend{display:flex;flex-wrap:wrap;gap:4px 16px;font-size:13px;color:var(--ink2);margin-bottom:4px}
.lk{display:inline-block;width:14px;height:2px;border-radius:1px;vertical-align:middle;margin-right:6px}
.lb{display:inline-block;width:10px;height:10px;border-radius:2px;vertical-align:-1px;margin-right:6px}
.chart{position:relative;outline:none}
.chart svg{display:block;width:100%;overflow:visible}
.chart text{fill:var(--ink2);font-size:11px;font-variant-numeric:tabular-nums}
.chart text.dl{fill:var(--ink);font-size:12px}
.tip{position:fixed;pointer-events:none;background:var(--surface);border:1px solid var(--ring);border-radius:8px;
padding:8px 10px;box-shadow:0 4px 18px rgba(0,0,0,.18);font-size:12px;display:none;z-index:10;min-width:150px}
.tip .t{color:var(--ink2);margin-bottom:4px}
.tip .r{display:flex;align-items:center;gap:6px;white-space:nowrap}
.tip .r b{font-size:13px}
.tip .r span{color:var(--ink2)}
table{border-collapse:collapse;width:100%;font-size:13px}
th{color:var(--ink2);font-weight:500;text-align:left}
td,th{padding:6px 8px;border-bottom:1px solid var(--grid);white-space:nowrap}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
.scroll{overflow-x:auto}
details summary{cursor:pointer;color:var(--ink2);font-size:13px;margin-top:8px}
details .scroll{max-height:320px;overflow:auto}
.empty{color:var(--ink2);font-size:13px;padding:8px 0}
.note{color:var(--ink2);font-size:12px;margin-top:20px;max-width:760px}
.loading .tiles,.loading .card{opacity:.6;transition:opacity .2s}
.err{color:#dc3c3d;font-size:13px}
.verdict{margin:8px 0 10px;max-width:820px}
</style>
</head>
<body>
<main id="app">
<header><h1>satmux relay</h1><span class="sub" id="meta">loading…</span><span class="err" id="err"></span></header>
<div class="filters" role="group" aria-label="Time range">
<button data-m="60">Last hour</button><button data-m="360">6 hours</button><button data-m="1440">24 hours</button>
</div>
<section class="tiles" id="tiles" aria-label="Summary"></section>
<section class="card"><h2>Where your traffic lands</h2>
<p class="sub" id="relay-at">The relay works best close to where the plane's traffic reaches the internet.</p>
<p class="verdict" id="verdict"></p><div class="scroll" id="places"></div></section>
<section class="card"><h2>Data per minute</h2>
<p class="sub">Streams and ground fetches: bytes the apps moved, and what crossed the satellite link after compression.</p>
<div id="c-traffic"></div></section>
<section class="card"><h2>Satellite round trip</h2>
<p class="sub">Measured by the relay on every carrier (relay → satellite → device and back).</p>
<div id="c-rtt"></div></section>
<section class="card"><h2>New connections</h2>
<p class="sub">Streams opened in one burst with their first bytes (0-RTT) and pages fetched on the ground (1-RTT).</p>
<div id="c-conn"></div></section>
<section class="card"><h2>VPN traffic</h2>
<p class="sub">Packet mode (iPhone, iPad, Mac apps): bytes per minute through the tunnel.</p>
<div id="c-tun"></div></section>
<section class="card"><h2>Devices</h2><p class="sub">One row per key, over the selected range.</p>
<div class="scroll" id="keys"></div></section>
<section class="card"><h2>Live carriers</h2><p class="sub">Connections open right now.</p>
<div class="scroll" id="carriers"></div></section>
<p class="note">How to read this. <b>Saved by compression</b> compares application bytes with the bytes of the frames that
carried them (VPN packets are not compressed). <b>Round trips saved</b> is an estimate: each stream opened with its first
bytes saves the connect round trip, plus the DNS lookup when the app gave a host name; each ground fetch saves DNS, TCP
and TLS (3) plus one per redirect, compared with doing it directly over the satellite. Time saved multiplies that by the
measured median round trip. Byte counts exclude TLS overhead. History is kept for 24 hours.</p>
</main>
<div class="tip" id="tip" role="status"></div>
<script>
"use strict";
const $ = (s) => document.querySelector(s);
const SVG = "http://www.w3.org/2000/svg";
let minutes = 60, data = null, timer = null;
try { minutes = +localStorage.getItem("satmux.minutes") || 60; } catch (e) {}

function fmtBytes(n) {
  if (n == null) return "–";
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0, v = Math.abs(n);
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return (n < 0 ? "-" : "") + (i && v < 10 ? v.toFixed(1) : Math.round(v)) + " " + u[i];
}
const fmtMs = (v) => v == null ? "–" : Math.round(v).toLocaleString() + " ms";
const fmtInt = (v) => v == null ? "–" : Math.round(v).toLocaleString();
function fmtDur(s) {
  if (s == null) return "–";
  if (s < 1) return "< 1 s";
  if (s < 90) return Math.round(s) + " s";
  if (s < 5400) return Math.round(s / 60) + " min";
  return (s / 3600).toFixed(1) + " h";
}
const fmtTime = (t) => new Date(t * 1000).toLocaleTimeString([], {hour: "2-digit", minute: "2-digit"});
function ago(t) { const s = Date.now() / 1000 - t; return s < 120 ? "now" : fmtDur(s) + " ago"; }

function h(tag, attrs, text) {
  const e = document.createElement(tag);
  for (const k in attrs || {}) e.setAttribute(k, attrs[k]);
  if (text != null) e.textContent = text;
  return e;
}
function s(tag, attrs) {
  const e = document.createElementNS(SVG, tag);
  for (const k in attrs || {}) e.setAttribute(k, attrs[k]);
  return e;
}
function niceMax(v) {
  if (!(v > 0)) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(v))), m = v / p;
  return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p;
}
// Group per-minute values into at most `cap` buckets (sum, or max for null-able samples).
function group(xs, values, cap, how) {
  const step = Math.max(1, Math.ceil(xs.length / cap)), gx = [], gv = values.map(() => []);
  for (let i = 0; i < xs.length; i += step) {
    gx.push(xs[i]);
    values.forEach((vals, k) => {
      const part = vals.slice(i, i + step).filter((v) => v != null);
      gv[k].push(!part.length ? (how === "sum" ? 0 : null)
        : how === "sum" ? part.reduce((a, b) => a + b, 0) : part.reduce((a, b) => a + b, 0) / part.length);
    });
  }
  return {xs: gx, values: gv, step};
}

const tip = $("#tip");
function showTip(evX, evY, title, rows) {
  tip.replaceChildren(h("div", {class: "t"}, title));
  for (const r of rows) {
    const row = h("div", {class: "r"});
    if (r.color) { const k = h("i", {class: "lk"}); k.style.background = r.color; row.append(k); }
    row.append(h("b", null, r.value), h("span", null, r.name));
    tip.append(row);
  }
  tip.style.display = "block";
  const w = tip.offsetWidth, ht = tip.offsetHeight;
  tip.style.left = Math.min(window.innerWidth - w - 8, evX + 14) + "px";
  tip.style.top = Math.max(8, Math.min(window.innerHeight - ht - 8, evY - ht - 10)) + "px";
}
const hideTip = () => { tip.style.display = "none"; };

function legend(series, box) {
  const lg = h("div", {class: "legend"});
  for (const sr of series) {
    const it = h("span"), k = h("i", {class: box ? "lb" : "lk"});
    k.style.background = sr.color; it.append(k, document.createTextNode(sr.name)); lg.append(it);
  }
  return lg;
}

function tableView(xs, series, fmt) {
  const d = h("details"), wrap = h("div", {class: "scroll"}), t = h("table"), hr = h("tr");
  d.append(h("summary", null, "Show as table"));
  hr.append(h("th", null, "Minute"));
  series.forEach((sr) => hr.append(h("th", {class: "n"}, sr.name)));
  t.append(hr);
  for (let i = xs.length - 1; i >= 0; i--) {
    if (series.every((sr) => !sr.values[i])) continue;
    const tr = h("tr");
    tr.append(h("td", null, fmtTime(xs[i])));
    series.forEach((sr) => tr.append(h("td", {class: "n"}, fmt(sr.values[i]))));
    t.append(tr);
  }
  if (t.children.length === 1) {
    const tr = h("tr");
    tr.append(h("td", {colspan: series.length + 1}, "No data in this range"));
    t.append(tr);
  }
  wrap.append(t); d.append(wrap);
  return d;
}

function frame(root, xs, maxY, fmt, height, empty) {
  const W = Math.max(260, root.clientWidth), H = height || 190, L = 58, T = 10, B = 24;
  const R = W < 560 ? 12 : 104;   // narrow screens: no room for direct labels, the legend names the series
  const svg = s("svg", {viewBox: `0 0 ${W} ${H}`, height: H, role: "img"});
  const x = (i) => L + (xs.length <= 1 ? 0 : i * (W - L - R) / (xs.length - 1));
  const y = (v) => T + (H - T - B) * (1 - v / maxY);
  for (let g = 0; g <= (empty ? 0 : 4); g++) {
    const v = maxY * g / 4, yy = y(v);
    svg.append(s("line", {x1: L, x2: W - R, y1: yy, y2: yy, stroke: g ? "var(--grid)" : "var(--axis)", "stroke-width": 1}));
    const t = s("text", {x: L - 8, y: yy + 4, "text-anchor": "end"}); t.textContent = fmt(v); svg.append(t);
  }
  if (empty) {
    const t = s("text", {x: (L + W - R) / 2, y: H / 2, "text-anchor": "middle"});
    t.textContent = "No data in this range";
    svg.append(t);
  }
  const ticks = tickCount(W - L - R, xs.length);
  for (let k = 0; k < ticks; k++) {
    const i = Math.round(k * (xs.length - 1) / Math.max(1, ticks - 1));
    const t = s("text", {x: x(i), y: H - 6, "text-anchor": k === 0 ? "start" : k === ticks - 1 ? "end" : "middle"});
    t.textContent = fmtTime(xs[i]); svg.append(t);
  }
  return {svg, W, H, L, R, T, B, x, y};
}
// One time label per ~80px of plot, between 2 and 6.
const tickCount = (plotWidth, n) => Math.max(Math.min(2, n), Math.min(6, n, Math.floor(plotWidth / 80)));

const box_narrow = (root) => root.clientWidth < 560;
function lineChart(root, xs, series, fmt, floor) {
  root.replaceChildren();
  const g = group(xs, series.map((sr) => sr.values), 360, series[0].sum ? "sum" : "avg");
  const gs = series.map((sr, k) => ({...sr, values: g.values[k]}));
  if (gs.length > 1 || box_narrow(root)) root.append(legend(gs, false));
  const box = h("div", {class: "chart", tabindex: "0", "aria-label": series.map((x) => x.name).join(", ") + " over time"});
  root.append(box);
  const all = gs.flatMap((sr) => sr.values).filter((v) => v != null);
  const empty = !all.some((v) => v > 0);
  const f = frame(box, g.xs, niceMax(Math.max(floor || 1, ...all)), fmt, 190, empty);
  const labels = [];
  gs.forEach((sr) => {
    if (empty) return;
    let d = "", pen = false, last = -1;
    sr.values.forEach((v, i) => {
      if (v == null) { pen = false; return; }
      d += (pen ? "L" : "M") + f.x(i).toFixed(1) + " " + f.y(v).toFixed(1); pen = true; last = i;
    });
    if (d) {
      f.svg.append(s("path", {d, fill: "none", stroke: sr.color, "stroke-width": 2,
        "stroke-linejoin": "round", "stroke-linecap": "round"}));
    }
    if (last >= 0 && sr.values[last] > 0) labels.push({sr, i: last, yy: f.y(sr.values[last])});
  });
  labels.sort((a, b) => a.yy - b.yy);
  for (let k = 1; k < labels.length; k++) if (labels[k].yy - labels[k - 1].yy < 14) labels[k].yy = labels[k - 1].yy + 14;
  for (const lb of f.R > 40 ? labels : []) {
    const cx = f.x(lb.i);
    f.svg.append(s("circle", {cx, cy: f.y(lb.sr.values[lb.i]), r: 4, fill: lb.sr.color, stroke: "var(--surface)", "stroke-width": 2}));
    const t = s("text", {x: f.W - f.R + 10, y: lb.yy + 4, class: "dl"}); t.textContent = lb.sr.name; f.svg.append(t);
  }
  const hair = s("line", {y1: f.T, y2: f.H - f.B, stroke: "var(--axis)", "stroke-width": 1, visibility: "hidden"});
  const dots = gs.map((sr) => s("circle", {r: 4, fill: sr.color, stroke: "var(--surface)", "stroke-width": 2, visibility: "hidden"}));
  f.svg.append(hair, ...dots);
  const hit = s("rect", {x: f.L, y: 0, width: f.W - f.L - f.R + 10, height: f.H, fill: "transparent"});
  f.svg.append(hit);
  box.append(f.svg);
  let cur = -1;
  function at(i, cx, cy) {
    cur = Math.max(0, Math.min(g.xs.length - 1, i));
    const xx = f.x(cur); hair.setAttribute("x1", xx); hair.setAttribute("x2", xx); hair.setAttribute("visibility", "visible");
    gs.forEach((sr, k) => {
      const v = sr.values[cur];
      if (v == null) { dots[k].setAttribute("visibility", "hidden"); return; }
      dots[k].setAttribute("cx", xx); dots[k].setAttribute("cy", f.y(v)); dots[k].setAttribute("visibility", "visible");
    });
    const span = g.step > 1 ? `${fmtTime(g.xs[cur])} (${g.step} min${series[0].sum ? " total" : " average"})` : fmtTime(g.xs[cur]);
    const r = box.getBoundingClientRect();
    showTip(cx != null ? cx : r.left + xx * r.width / f.W, cy != null ? cy : r.top + 20, span,
      gs.map((sr) => ({color: sr.color, name: sr.name, value: fmt(sr.values[cur])})));
  }
  hit.addEventListener("pointermove", (e) => {
    const r = box.getBoundingClientRect(), px = (e.clientX - r.left) * f.W / r.width;
    at(Math.round((px - f.L) / Math.max(1e-9, (f.W - f.L - f.R)) * (g.xs.length - 1)), e.clientX, e.clientY);
  });
  const off = () => {
    hideTip();
    hair.setAttribute("visibility", "hidden");
    dots.forEach((d) => d.setAttribute("visibility", "hidden"));
  };
  hit.addEventListener("pointerleave", off);
  box.addEventListener("blur", off);
  box.addEventListener("keydown", (e) => {
    if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
      e.preventDefault();
      at((cur < 0 ? g.xs.length - 1 : cur) + (e.key === "ArrowLeft" ? -1 : 1));
    }
    if (e.key === "Escape") off();
  });
  root.append(tableView(xs, series, fmt));
}

function barChart(root, xs, series, fmt) {
  root.replaceChildren();
  const g = group(xs, series.map((sr) => sr.values), 60, "sum");
  const gs = series.map((sr, k) => ({...sr, values: g.values[k]}));
  root.append(legend(gs, true));
  const box = h("div", {class: "chart", tabindex: "0", "aria-label": "New connections per interval"});
  root.append(box);
  const totals = g.xs.map((_, i) => gs.reduce((a, sr) => a + sr.values[i], 0));
  const f = frame(box, g.xs, niceMax(Math.max(4, ...totals)), (v) => fmtInt(v), 190, !totals.some((v) => v > 0));
  const n = g.xs.length, band = (f.W - f.L - f.R) / Math.max(1, n), bw = Math.max(2, Math.min(24, band - 2));
  const xc = (i) => f.L + band * i + band / 2;
  // re-place x tick labels at band centres
  [...f.svg.querySelectorAll("text")].filter((t) => t.getAttribute("y") == f.H - 6).forEach((t) => t.remove());
  const ticks = tickCount(f.W - f.L - f.R, n);
  for (let k = 0; k < ticks; k++) {
    const i = Math.round(k * (n - 1) / Math.max(1, ticks - 1));
    const t = s("text", {x: xc(i), y: f.H - 6, "text-anchor": "middle"}); t.textContent = fmtTime(g.xs[i]); f.svg.append(t);
  }
  const marks = [];
  for (let i = 0; i < n; i++) {
    let cum = 0, j = 0;
    const parts = gs.map((sr, k) => ({v: sr.values[i], k})).filter((p) => p.v > 0);
    for (const p of parts) {
      const yTop = f.y(cum + p.v), yBottom = f.y(cum) - (j ? 2 : 0);   // 2px surface gap between segments
      const hgt = Math.max(1, yBottom - yTop), x0 = xc(i) - bw / 2, y0 = yBottom - hgt;
      const r = Math.min(4, bw / 2, hgt);
      const d = j === parts.length - 1
        ? `M${x0} ${yBottom}V${y0 + r}Q${x0} ${y0} ${x0 + r} ${y0}H${x0 + bw - r}Q${x0 + bw} ${y0} ${x0 + bw} ${y0 + r}V${yBottom}Z`
        : `M${x0} ${yBottom}V${y0}H${x0 + bw}V${yBottom}Z`;
      const m = s("path", {d, fill: gs[p.k].color});
      f.svg.append(m);
      marks.push({m, i});
      cum += p.v;
      j++;
    }
  }
  const hits = [];
  for (let i = 0; i < n; i++) {
    const r = s("rect", {x: f.L + band * i, y: f.T, width: band, height: f.H - f.T - f.B, fill: "transparent"});
    r.addEventListener("pointermove", (e) => show(i, e.clientX, e.clientY));
    r.addEventListener("pointerleave", () => { hideTip(); lift(-1); });
    hits.push(r); f.svg.append(r);
  }
  box.append(f.svg);
  let cur = -1;
  function lift(i) { marks.forEach((mk) => mk.m.setAttribute("opacity", i < 0 || mk.i === i ? 1 : 0.55)); }
  function show(i, cx, cy) {
    cur = Math.max(0, Math.min(n - 1, i)); lift(cur);
    const r = box.getBoundingClientRect();
    const span = g.step > 1 ? `${fmtTime(g.xs[cur])} (${g.step} min)` : fmtTime(g.xs[cur]);
    showTip(cx != null ? cx : r.left + xc(cur) * r.width / f.W, cy != null ? cy : r.top + 20, span,
      gs.map((sr) => ({color: sr.color, name: sr.name, value: fmtInt(sr.values[cur])})));
  }
  box.addEventListener("keydown", (e) => {
    if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
      e.preventDefault();
      show((cur < 0 ? n - 1 : cur) + (e.key === "ArrowLeft" ? -1 : 1));
    }
    if (e.key === "Escape") { hideTip(); lift(-1); }
  });
  box.addEventListener("blur", () => { hideTip(); lift(-1); });
  root.append(tableView(xs, series, fmtInt));
}

function tile(label, value, sub) {
  const t = h("div", {class: "tile"});
  t.append(h("div", {class: "label"}, label), h("div", {class: "value"}, value), h("div", {class: "sub"}, sub));
  return t;
}

function table(root, cols, rows, empty) {
  root.replaceChildren();
  if (!rows.length) { root.append(h("div", {class: "empty"}, empty)); return; }
  const t = h("table"), hr = h("tr");
  cols.forEach((c) => hr.append(h("th", c.n ? {class: "n"} : {}, c.label)));
  t.append(hr);
  rows.forEach((r) => {
    const tr = h("tr");
    cols.forEach((c) => tr.append(h("td", c.n ? {class: "n"} : {}, c.get(r))));
    t.append(tr);
  });
  root.append(t);
}

function regionName(cc) {
  try { return new Intl.DisplayNames(["en"], {type: "region"}).of(cc) || cc; } catch (e) { return cc; }
}
function placeName(g) {
  if (!g) return "an unknown place";
  const country = g.country ? regionName(g.country) : null;
  return [g.city, country === g.city ? null : country].filter(Boolean).join(", ") || "an unknown place";
}
const VERDICT = {good: "✓ Good", fair: "~ OK", far: "! Far"};

function renderPlaces(p) {
  const relay = p.relay, top = p.exits[0];
  $("#relay-at").textContent = relay
    ? `Relay: ${placeName(relay)}${relay.org ? " · " + relay.org : ""}. It works best close to where the plane's traffic`
      + " reaches the internet."
    : p.lookups ? "Looking up the relay's location…" : "Location lookups are off on this relay (--geoip-url).";
  let txt;
  if (!top) {
    txt = "No device connected in this range yet, so there is no exit point to show.";
  } else {
    const where = placeName(top.geo);
    txt = `Your traffic reached the internet in ${where}${top.geo && top.geo.org ? " (" + top.geo.org + ")" : ""}`;
    if (relay) txt += `; the relay is in ${placeName(relay)}`;
    if (top.distance_km != null) txt += `, ${top.distance_km.toLocaleString()} km away`;
    txt += ". ";
    if (top.ground_ms != null) {
      const how = top.method === "distance estimate" ? "estimated from the distance" : "measured";
      const share = top.rtt_p50 ? `, ${Math.round(100 * top.ground_ms / top.rtt_p50)}% of your ${fmtMs(top.rtt_p50)} round trip` : "";
      txt += `Getting from there to the relay costs about ${fmtMs(top.ground_ms)} on every round trip (${how}${share}). `;
      txt += top.verdict === "good"
        ? "Good placement: the relay is close to where your traffic lands."
        : `A relay near ${top.geo && top.geo.city ? top.geo.city : where} would save about that much on every round trip.`;
    } else {
      txt += "The time from there to the relay is not known yet.";
    }
  }
  $("#verdict").textContent = txt;
  table($("#places"), [
    {label: "Exit point", get: (r) => placeName(r.geo)},
    {label: "Network", get: (r) => (r.geo && r.geo.org) || "–"},
    {label: "Address", get: (r) => r.ip},
    {label: "Carriers", n: 1, get: (r) => fmtInt(r.carriers)},
    {label: "Round trip", n: 1, get: (r) => fmtMs(r.rtt_p50)},
    {label: "Exit → relay", n: 1, get: (r) => r.ground_ms == null ? "–"
      : fmtMs(r.ground_ms) + (r.method === "distance estimate" ? " (est.)" : "")},
    {label: "Distance", n: 1, get: (r) => r.distance_km == null ? "–" : r.distance_km.toLocaleString() + " km"},
    {label: "Placement", get: (r) => VERDICT[r.verdict] || "–"},
    {label: "Last seen", n: 1, get: (r) => ago(r.last_seen)}], p.exits, "No exit points in this range.");
}

function render() {
  const d = data, w = d.window, sr = d.series;
  const css = getComputedStyle(document.documentElement);
  const c1 = css.getPropertyValue("--s1").trim(), c2 = css.getPropertyValue("--s2").trim();
  $("#meta").textContent = `${d.server} · up ${fmtDur(d.uptime)} · updated ${new Date(d.now * 1000).toLocaleTimeString()}`;
  const saved = w.payload_up + w.payload_down - (w.dwire_up + w.dwire_down);
  const pay = w.payload_up + w.payload_down;
  const tiles = $("#tiles");
  tiles.replaceChildren(
    tile("Saved by compression", fmtBytes(Math.max(0, saved)),
      pay ? `${Math.max(0, Math.round(100 * saved / pay))}% fewer bytes than the apps moved` : "no stream or fetch traffic yet"),
    tile("Satellite round trip", fmtMs(w.rtt_p50), w.rtt_p50 == null ? "no measurement yet" : `median · p90 ${fmtMs(w.rtt_p90)}`),
    tile("Round trips saved", fmtInt(w.rtt_saved),
      w.rtt_saved && w.rtt_p50 ? `${w.rtt_saved * w.rtt_p50 >= 1000 ? "≈ " : ""}${fmtDur(w.rtt_saved * w.rtt_p50 / 1000)}`
        + " less waiting (estimate)" : "estimate, see notes below"),
    tile("Ground connect", fmtMs(w.connect_p50),
      w.connect_p50 == null ? "no connections yet" : `relay → origin · p90 ${fmtMs(w.connect_p90)}`),
    tile("Carriers now", fmtInt(d.carriers.length), `${d.sessions} device session${d.sessions === 1 ? "" : "s"} · ${d.tun_sessions} VPN`),
    tile("Over the satellite link", fmtBytes(w.wire_up + w.wire_down), `↑ ${fmtBytes(w.wire_up)} · ↓ ${fmtBytes(w.wire_down)}`),
    tile("VPN packets dropped", fmtInt(w.drops),
      w.drops ? `${(100 * w.drops / (w.drops + w.tun_packets_down)).toFixed(2)}% of downloads · the link was full`
        : "dropped only when the link is saturated")
  );
  renderPlaces(d.places);
  lineChart($("#c-traffic"), sr.t, [
    {name: "App data", color: c1, values: sr.payload, sum: true},
    {name: "Over the link", color: c2, values: sr.wire, sum: true}], fmtBytes, 4096);
  lineChart($("#c-rtt"), sr.t, [
    {name: "Median", color: c1, values: sr.rtt_p50},
    {name: "90th percentile", color: c2, values: sr.rtt_p90}], fmtMs, 10);
  barChart($("#c-conn"), sr.t, [
    {name: "Streams (0-RTT)", color: c1, values: sr.opens},
    {name: "Ground fetches", color: c2, values: sr.fetches}], fmtInt);
  lineChart($("#c-tun"), sr.t, [{name: "VPN data", color: c1, values: sr.tun_bytes, sum: true}], fmtBytes, 4096);
  const keys = Object.entries(d.keys).map(([name, k]) => ({name, ...k})).sort((a, b) => b.last_seen - a.last_seen);
  table($("#keys"), [
    {label: "Key", get: (r) => r.name},
    {label: "App data", n: 1, get: (r) => fmtBytes(r.payload_up + r.payload_down)},
    {label: "Saved", n: 1, get: (r) => fmtBytes(Math.max(0, r.payload_up + r.payload_down - r.dwire_up - r.dwire_down))},
    {label: "VPN data", n: 1, get: (r) => fmtBytes(r.tun_bytes_up + r.tun_bytes_down)},
    {label: "Streams", n: 1, get: (r) => fmtInt(r.opens)},
    {label: "Fetches", n: 1, get: (r) => fmtInt(r.fetches)},
    {label: "Round trips saved", n: 1, get: (r) => fmtInt(r.rtt_saved)},
    {label: "Last seen", n: 1, get: (r) => ago(r.last_seen)}], keys, "No device used the relay in this range.");
  table($("#carriers"), [
    {label: "#", n: 1, get: (r) => String(r.id)},
    {label: "Key", get: (r) => r.key},
    {label: "From", get: (r) => r.peer},
    {label: "Mode", get: (r) => (r.packet ? "VPN" : "streams") + (r.version === 3 ? " · legacy v3" : "")},
    {label: "Open for", n: 1, get: (r) => fmtDur(r.age)},
    {label: "Round trip", n: 1, get: (r) => fmtMs(r.rtt_ms)},
    {label: "Streams", n: 1, get: (r) => fmtInt(r.streams)},
    {label: "Sent", n: 1, get: (r) => fmtBytes(r.tx)},
    {label: "Received", n: 1, get: (r) => fmtBytes(r.rx)}], d.carriers, "No carrier is connected.");
}

async function load() {
  document.body.classList.add("loading");
  try {
    const r = await fetch(`stats.json?minutes=${minutes}`, {cache: "no-store"});
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    data = await r.json();
    $("#err").textContent = "";
    render();
  } catch (e) {
    $("#err").textContent = `Could not refresh: ${e.message}`;
  } finally {
    document.body.classList.remove("loading");
  }
}
function setRange(m) {
  minutes = m;
  try { localStorage.setItem("satmux.minutes", String(m)); } catch (e) {}
  document.querySelectorAll(".filters button").forEach((b) => b.setAttribute("aria-pressed", String(+b.dataset.m === m)));
  load();
}
document.querySelectorAll(".filters button").forEach((b) => b.addEventListener("click", () => setRange(+b.dataset.m)));
let rz = null;
window.addEventListener("resize", () => { clearTimeout(rz); rz = setTimeout(() => data && render(), 150); });
window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => data && render());
setRange([60, 360, 1440].includes(minutes) ? minutes : 60);
timer = setInterval(load, 15000);
</script>
</body>
</html>
"""


# ======================== CLI ========================

def build_parser():
    ap = argparse.ArgumentParser(description="satmux ground relay and laptop client")
    sub = ap.add_subparsers(dest="mode", required=True)

    s = sub.add_parser("server", help="run the ground relay")
    s.add_argument("--host", default="0.0.0.0")
    s.add_argument("--port", type=int, default=8444, help="carrier v4 (TLS) port")
    s.add_argument("--legacy-port", type=int, default=0, help="also accept v3 plaintext carriers here (old clients)")
    s.add_argument("--no-v4", dest="accept_v4", action="store_false",
                   help="refuse v4 clients (ALPN satmux/4): only v5, so the relay looks like a web server to everyone else")
    s.add_argument("--clock-skew", type=float, default=300.0, help="seconds a v5 client's clock may be off")
    s.add_argument("--admin-pubkey", default="", help="Ed25519 public key (PEM) whose signed keyrings this relay accepts")
    s.add_argument("--admin-from", action="append", default=[], metavar="CIDR",
                   help="networks a keyring push may come from (repeatable; required with --admin-pubkey)")
    s.add_argument("--relay-name", default="", help="this relay's name (keyring pushes must name it)")
    s.add_argument("--pair", default="", metavar="CODE@HOST",
                   help="on start, ask the home relay at HOST to add this relay (code from satmuxctl's page)")
    s.add_argument("--pair-pin", default="", help="the home relay's certificate pin (else its first certificate is trusted)")
    s.add_argument("--pair-addr", default="", metavar="HOST[:PORT]",
                   help="the address satmuxctl should reach this relay on (default: the address the home relay sees, --port)")
    s.add_argument("--psk-hex", default="", help="single PSK (env SATMUX_PSK); named 'default'")
    s.add_argument("--keyring", default=os.environ.get("SATMUX_KEYRING", ""), help="file of '<name> <hex> [expires=]'")
    s.add_argument("--cert", default=os.environ.get("SATMUX_CERT", ""))
    s.add_argument("--key", default=os.environ.get("SATMUX_KEY", ""))
    s.add_argument("--state-dir", default=os.environ.get("SATMUX_STATE_DIR", ""), help="create cert.pem/key.pem here if missing")
    s.add_argument("--health-host", default="127.0.0.1")
    s.add_argument("--health-port", type=int, default=0, help="HTTP /healthz and /metrics")
    s.add_argument("--handshake-timeout", type=float, default=10.0)
    s.add_argument("--handshake-rate", type=float, default=5.0,
                   help="handshakes per second per source address (a whole plane can share one NAT address)")
    s.add_argument("--handshake-burst", type=float, default=60.0)
    s.add_argument("--max-handshakes", type=int, default=256, help="concurrent unauthenticated connections")
    s.add_argument("--max-auth-failures", type=int, default=10,
                   help="bad keys or wrong protocol per address per minute before a ban (0: never ban)")
    s.add_argument("--ban-seconds", type=float, default=3600.0)
    s.add_argument("--max-carriers-per-key", type=int, default=64)
    s.add_argument("--max-streams", type=int, default=512, help="open streams per carrier")
    s.add_argument("--open-rate", type=float, default=100.0, help="stream opens per second per carrier")
    s.add_argument("--open-burst", type=float, default=400.0)
    s.add_argument("--max-pending", type=int, default=524288, help="bytes buffered per stream before its connect completes")
    s.add_argument("--connect-timeout", type=float, default=8.0)
    s.add_argument("--idle-timeout", type=float, default=75.0, help="close carriers silent this long")
    s.add_argument("--ping-interval", type=float, default=15.0, help="advised to clients")
    s.add_argument("--allow-private", action="store_true", help="let clients reach private / loopback addresses")
    s.add_argument("--allow-cidr", action="append", help="always reachable (repeatable)")
    s.add_argument("--deny-cidr", action="append", help="never reachable (repeatable)")
    s.add_argument("--deny-port", action="append", help="destination ports refused (default 25)")
    s.add_argument("--tun", action="store_true", help="enable packet mode (native VPN apps)")
    s.add_argument("--tun-backend", choices=["tun", "loopback"], default="tun", help="loopback = test echo, no root")
    s.add_argument("--tun-name", default="satmux0")
    s.add_argument("--tun-net", default="10.77.0.0/24")
    s.add_argument("--tun-dns", default="1.1.1.1,9.9.9.9")
    s.add_argument("--tun-mtu", type=int, default=1380)
    s.add_argument("--tun-setup", action=argparse.BooleanOptionalAction, default=True,
                   help="configure address, forwarding and NAT for the TUN device")
    s.add_argument("--tun-queue-bytes", type=int, default=262144, help="drop packets when a carrier queues more")
    s.add_argument("--tun-session-linger", type=float, default=180.0, help="keep a packet session's address after its last carrier")
    s.add_argument("--vpn-backend", choices=["wg", "test"], default="wg",
                   help="VPNs from satmuxctl: wg = wireguard-go / amneziawg-go / openvpn processes; test = pretend (tests)")
    s.add_argument("--vpn-wireguard-go", default="wireguard-go", help="the wireguard-go binary")
    s.add_argument("--vpn-amneziawg-go", default="amneziawg-go", help="the amneziawg-go binary (AmneziaWG VPNs)")
    s.add_argument("--vpn-openvpn", default="openvpn", help="the openvpn binary (OpenVPN VPNs)")
    s.add_argument("--stats-file", default="", help="where the stats page keeps its history (default <state-dir>/stats.json)")
    s.add_argument("--rtt-probe-interval", type=float, default=30.0, help="relay-side RTT probes per carrier (0: off)")
    s.add_argument("--initcwnd", type=int, default=64,
                   help="initial TCP window (segments) on the default routes, Linux as root; 0 leaves them alone. "
                        "A first response of up to ~80 KB then crosses a satellite link in one round trip")
    s.add_argument("--stats-on-tunnel", action=argparse.BooleanOptionalAction, default=True,
                   help="also serve the stats page on the TUN gateway address for packet-mode clients")
    s.add_argument("--geoip-url", default="https://ipinfo.io/{ip}/json",
                   help="IP-location service for the stats page ({ip} is replaced; '' turns lookups off)")
    s.add_argument("--geoip-private", action="store_true", help=argparse.SUPPRESS)   # tests: look up private addresses too
    s.add_argument("--ground-probe", action=argparse.BooleanOptionalAction, default=True,
                   help="time the relay -> client exit address leg (TCP connect, else ping)")
    s.add_argument("-v", "--verbose", action="store_true")

    c = sub.add_parser("client", help="run the laptop client (SOCKS5, HTTP CONNECT, 1-RTT gate, gh socket)")
    c.add_argument("--host", default="")
    c.add_argument("--port", type=int, default=8444)
    c.add_argument("--psk-hex", default="")
    c.add_argument("--pin", default=os.environ.get("SATMUX_PIN", ""), help="relay certificate SHA-256 (hex)")
    c.add_argument("--profile", default=os.environ.get("SATMUX_PROFILE", ""), help="satmux:// profile instead of host/psk/pin")
    c.add_argument("--proto", type=int, choices=(4, 5), default=None,
                   help="carrier handshake (default: the profile's, else 4)")
    c.add_argument("--legacy", action="store_true", help="speak carrier v3 (plaintext frames) to an old relay")
    c.add_argument("--carriers", type=int, default=12)
    c.add_argument("--listen", default="127.0.0.1")
    c.add_argument("--socks-port", type=int, default=1080)
    c.add_argument("--http-port", type=int, default=8080)
    c.add_argument("--fast-port", type=int, default=8081)
    c.add_argument("--gh-sock", default=os.environ.get("SATMUX_GH_SOCK", "/tmp/satmux-gh-tls.sock"))
    c.add_argument("--bind-iface", default="", help="Linux: spread carriers over these interfaces (comma list), "
                   "e.g. two cabin Wi-Fi uplinks; the relay recombines them")
    c.add_argument("--transparent-port", type=int, default=0, help="Linux router: accept TCP redirected from "
                   "the LAN (REDIRECT) on this port and open it through the relay (0: off)")
    c.add_argument("--transparent-listen", default="0.0.0.0", help=argparse.SUPPRESS)
    c.add_argument("--status-file", default="", help="write the client's state as JSON here every 2 s (router page)")
    c.add_argument("-v", "--verbose", action="store_true")

    k = sub.add_parser("keygen", help="create the relay cert (once) and a new PSK; print the client profile")
    k.add_argument("--state-dir", default=os.environ.get("SATMUX_STATE_DIR", "./satmux-state"))
    k.add_argument("--name", default="default")
    k.add_argument("--expires", default="", help="YYYY-MM-DD")
    k.add_argument("--host", default="", help="relay address, to print a satmux:// profile")
    k.add_argument("--port", type=int, default=8444, help="the port clients dial (e.g. 443 when the router forwards it)")
    k.add_argument("--alt-port", type=int, action="append", help="fallback port clients try next (repeatable)")
    k.add_argument("--relay", action="append", metavar="HOST:PORT~PIN", help="another relay for the profile (repeatable)")
    k.add_argument("--relay-name", default="", help="name this relay's key is derived for (default: --host)")
    k.add_argument("--no-derive", action="store_true", help="plain shared key (no per-relay keys), as before 0.4")

    pr = sub.add_parser("profile", help="print the satmux:// profile of an existing key (new address or port)")
    pr.add_argument("name")
    pr.add_argument("--host", required=True, help="address clients dial")
    pr.add_argument("--port", type=int, default=8444, help="port clients dial (e.g. 443)")
    pr.add_argument("--proto", type=int, choices=(4, 5), default=5)
    pr.add_argument("--alt-port", type=int, action="append", help="fallback port clients try next (repeatable)")
    pr.add_argument("--relay", action="append", metavar="HOST:PORT~PIN", help="another relay for the profile (repeatable)")
    pr.add_argument("--state-dir", default=os.environ.get("SATMUX_STATE_DIR", "./satmux-state"))

    rb = sub.add_parser("region-bundle", help="JSON with a cloud relay's certificate, key and derived keyring")
    rb.add_argument("--relay-name", required=True, help="e.g. nl.relay.example.com")
    rb.add_argument("--state-dir", default=os.environ.get("SATMUX_STATE_DIR", "./satmux-state"))

    dk = sub.add_parser("derive-keyring", help="print the keyring for another relay (each device key derived for its name)")
    dk.add_argument("--relay-name", required=True)
    dk.add_argument("--state-dir", default=os.environ.get("SATMUX_STATE_DIR", "./satmux-state"))

    p = sub.add_parser("pin", help="print the certificate pin of a relay cert.pem")
    p.add_argument("cert")

    pa = sub.add_parser("pair", help="ask the home relay to add this relay (once; approve it on satmuxctl's page)")
    pa.add_argument("spec", metavar="CODE@HOST[:PORT]")
    pa.add_argument("--cert", required=True, help="this relay's cert.pem (its pin goes in the request)")
    pa.add_argument("--relay-name", default="", help="this relay's name, as on the page")
    pa.add_argument("--addr", default="", metavar="HOST[:PORT]", help="where satmuxctl reaches this relay")
    pa.add_argument("--port", type=int, default=PAIR_PORT, help="port when --addr names none")
    pa.add_argument("--home-pin", default="", help="the home relay's certificate pin")
    pa.add_argument("--wait", type=float, default=PAIR_TTL, help="keep trying this many seconds")
    return ap


def split_pair_addr(addr: str, port: int) -> tuple:
    """"203.0.113.7:993" -> ("203.0.113.7", 993); "relay.example.com" -> (it, port)."""
    if addr.startswith("["):
        host, _, rest = addr[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") else port
    if addr.count(":") == 1:
        host, _, p = addr.partition(":")
        return host, int(p)
    return addr, port


def start_pairing(args, cert_pin: bytes):
    """--pair: in the background, so the relay serves while the request waits for satmuxctl."""
    import threading
    host, port = split_pair_addr(args.pair_addr, args.port)
    threading.Thread(target=pair_until_taken, daemon=True,
                     args=(args.pair, cert_pin.hex(), args.relay_name, host, port, args.pair_pin)).start()


def cmd_pair(args):
    host, port = split_pair_addr(args.addr, args.port)
    ok = pair_until_taken(args.spec, cert_pin_from_pem(args.cert).hex(), args.relay_name, host, port,
                          args.home_pin, wait=args.wait)
    sys.exit(0 if ok else 1)


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.mode == "server":
        try:
            asyncio.run(run_server(args))
        except ValueError as e:
            sys.exit(f"satmux: {e}")
    elif args.mode == "client":
        if not args.host and not args.profile:
            sys.exit("client needs --host (or --profile)")
        asyncio.run(run_client(args))
    elif args.mode == "keygen":
        cmd_keygen(args)
    elif args.mode == "profile":
        cmd_profile(args)
    elif args.mode == "derive-keyring":
        cmd_derive_keyring(args)
    elif args.mode == "region-bundle":
        cmd_region_bundle(args)
    elif args.mode == "pin":
        cmd_pin(args)
    elif args.mode == "pair":
        cmd_pair(args)


if __name__ == "__main__":
    main()
