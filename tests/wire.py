"""Independent reference implementation of the satmux v4 wire protocol, written from
docs/PROTOCOL.md (it does not import satmux.py), used to test a real relay process."""
import asyncio
import hashlib
import hmac
import json
import os
import ssl
import struct
import time
import zlib

HDR = "!BIH"
FT = {
    "OPEN": 1, "DATA": 4, "DATA_ZLIB": 5, "FIN": 6, "RST": 7, "PING": 8, "PONG": 9, "FETCH": 10,
    "TUN_OPEN": 12, "TUN_CONFIG": 13, "IP": 14, "GOAWAY": 15,
}


def client_mac(psk, nonce, flags, sess_id, cert_hash):
    return hmac.new(psk, b"satmux/4 client" + nonce + bytes([4, flags]) + sess_id + cert_hash, hashlib.sha256).digest()


def server_mac(psk, nonce, sess_id, cert_hash):
    return hmac.new(psk, b"satmux/4 server" + nonce + sess_id + cert_hash, hashlib.sha256).digest()


def client_mac5(psk, flags, sess_id, ts, cnonce, cert_hash):
    msg = b"satmux/5 client" + bytes([5, flags]) + sess_id + struct.pack("!Q", ts) + cnonce + cert_hash
    return hmac.new(psk, msg, hashlib.sha256).digest()


def server_mac5(psk, cnonce, sess_id, cert_hash):
    return hmac.new(psk, b"satmux/5 server" + cnonce + sess_id + cert_hash, hashlib.sha256).digest()


def hello5(psk, flags, sess_id, cert_hash, ts=None, cnonce=None):
    ts = int(time.time()) if ts is None else ts
    cnonce = cnonce or os.urandom(16)
    return b"SMX5" + bytes([5, flags]) + sess_id + struct.pack("!Q", ts) + cnonce + \
        client_mac5(psk, flags, sess_id, ts, cnonce, cert_hash), cnonce


DECOY_PREFIX = b"HTTP/1.1 404 Not Found\r\n"


def enc(ftype, sid, payload=b""):
    return struct.pack(HDR, ftype, sid, len(payload)) + payload


class HandshakeRejected(Exception):
    pass


async def tls_open(host, port, alpn=None, timeout=5.0):
    """A bare TLS 1.3 connection (any ALPN list, or none): what a scanner or browser would open."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    if alpn:
        ctx.set_alpn_protocols(alpn)
    return await asyncio.wait_for(asyncio.open_connection(host, port, ssl=ctx, server_hostname=""), timeout)


class Carrier:
    def __init__(self, reader, writer, info):
        self.reader, self.writer, self.info = reader, writer, info

    @classmethod
    async def connect(cls, host, port, psk, pin=None, sess_id=None, flags=0, mac_cert_hash=None, timeout=5.0,
                      proto=4, ts=None, cnonce=None):
        reader, writer = await tls_open(host, port, ["http/1.1" if proto == 5 else "satmux/4"], timeout)
        der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
        cert_hash = hashlib.sha256(der).digest()
        if pin is not None and cert_hash != pin:
            writer.close()
            raise HandshakeRejected("pin mismatch")
        sess_id = sess_id or os.urandom(16)
        if proto == 5:
            hello, cnonce = hello5(psk, flags, sess_id, mac_cert_hash or cert_hash, ts, cnonce)
            writer.write(hello)
            try:
                await writer.drain()
                reply = await asyncio.wait_for(reader.readexactly(34), timeout)
            except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError) as e:
                writer.close()
                raise HandshakeRejected(repr(e))
            if reply.startswith(b"HTTP/"):
                writer.close()
                raise HandshakeRejected("decoy 404")
            if not hmac.compare_digest(reply[:32], server_mac5(psk, cnonce, sess_id, cert_hash)):
                writer.close()
                raise HandshakeRejected("bad server mac")
            info = json.loads(await reader.readexactly(struct.unpack("!H", reply[32:])[0]))
            c = cls(reader, writer, info)
            c.sess_id, c.cert_hash, c.cnonce = sess_id, cert_hash, cnonce
            return c
        try:
            head = await asyncio.wait_for(reader.readexactly(36), timeout)
            assert head[:4] == b"SMX4"
            nonce = head[4:]
            writer.write(b"SMX4" + bytes([4, flags]) + sess_id
                         + client_mac(psk, nonce, flags, sess_id, mac_cert_hash or cert_hash))
            await writer.drain()
            reply = await asyncio.wait_for(reader.readexactly(34), timeout)
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError) as e:
            writer.close()
            raise HandshakeRejected(repr(e))
        if not hmac.compare_digest(reply[:32], server_mac(psk, nonce, sess_id, cert_hash)):
            writer.close()
            raise HandshakeRejected("bad server mac")
        info = json.loads(await reader.readexactly(struct.unpack("!H", reply[32:])[0]))
        c = cls(reader, writer, info)
        c.sess_id, c.cert_hash = sess_id, cert_hash
        return c

    def send(self, *frames):
        self.writer.write(b"".join(frames))

    async def recv(self, timeout=5.0):
        hdr = await asyncio.wait_for(self.reader.readexactly(7), timeout)
        t, sid, n = struct.unpack(HDR, hdr)
        payload = await asyncio.wait_for(self.reader.readexactly(n), timeout) if n else b""
        return t, sid, payload

    async def recv_type(self, ftype, timeout=5.0):
        while True:
            t, sid, p = await self.recv(timeout)
            if t == ftype:
                return sid, p

    async def read_stream(self, sid, timeout=5.0):
        """Collect DATA for sid until FIN/RST. Returns (bytes, end_type, end_payload)."""
        out = bytearray()
        while True:
            t, s, p = await self.recv(timeout)
            if s != sid:
                continue
            if t == FT["DATA"]:
                out += p
            elif t == FT["DATA_ZLIB"]:
                out += zlib.decompress(p)
            elif t in (FT["FIN"], FT["RST"]):
                return bytes(out), t, p

    async def closed(self, timeout=5.0) -> bool:
        try:
            while True:
                data = await asyncio.wait_for(self.reader.read(65536), timeout)
                if not data:
                    return True
        except (ConnectionError, ssl.SSLError):
            return True
        except asyncio.TimeoutError:
            return False

    def close(self):
        self.writer.close()


def open_payload(host, port):
    return host.encode() + b"\x00" + struct.pack("!H", port)


def ipv4_checksum(b):
    if len(b) % 2:
        b += b"\x00"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def icmp_echo(src, dst, ident=0x1234, seq=1, data=b"satmux-ping"):
    icmp = bytearray(struct.pack("!BBHHH", 8, 0, 0, ident, seq) + data)
    icmp[2:4] = struct.pack("!H", ipv4_checksum(bytes(icmp)))
    ip = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), 1, 0, 64, 1, 0, bytes(src), bytes(dst)))
    ip[10:12] = struct.pack("!H", ipv4_checksum(bytes(ip)))
    return bytes(ip) + bytes(icmp)


def udp_packet(src, dst, sport, dport, data):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
    ip = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, bytes(src), bytes(dst)))
    ip[10:12] = struct.pack("!H", ipv4_checksum(bytes(ip)))
    return bytes(ip) + udp


def tcp_syn(src, dst, sport, dport, seq=1000):
    """A bare TCP SYN (with a valid checksum), e.g. to see whether a port answers through the tunnel."""
    tcp = bytearray(struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, 0x02, 65535, 0, 0))
    pseudo = bytes(src) + bytes(dst) + struct.pack("!BBH", 0, 6, len(tcp))
    tcp[16:18] = struct.pack("!H", ipv4_checksum(pseudo + bytes(tcp)))
    ip = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, bytes(src), bytes(dst)))
    ip[10:12] = struct.pack("!H", ipv4_checksum(bytes(ip)))
    return bytes(ip) + bytes(tcp)
