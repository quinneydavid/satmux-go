#!/usr/bin/env python3
"""Lab only: a Linux packet-mode satmux client, standing in for the iPhone/Mac tunnel extension.

It opens N carriers with the packet flag, asks for a tunnel address (TUN_OPEN -> TUN_CONFIG),
brings up a TUN device with it, routes --route through it and moves IP packets both ways (one
carrier per flow, as the apps do). Needs root, /dev/net/tun and tests/wire.py on the path.

    tun_client.py --host ground --port 8444 --psk-hex ... --pin ... --route 198.51.100.0/25
"""
import argparse
import asyncio
import fcntl
import json
import os
import struct
import subprocess
import sys
import zlib

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests"))
from wire import FT, HDR, Carrier, enc  # noqa: E402

TUNSETIFF, IFF_TUN, IFF_NO_PI = 0x400454CA, 0x0001, 0x1000


def flow_hash(pkt: bytes) -> int:
    ihl = (pkt[0] & 0x0F) * 4
    key = pkt[12:20] + bytes([pkt[9]]) + (pkt[ihl:ihl + 4] if pkt[9] in (6, 17) else b"")
    return zlib.crc32(key)


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=8444)
    ap.add_argument("--psk-hex", required=True)
    ap.add_argument("--pin", required=True)
    ap.add_argument("--carriers", type=int, default=6)
    ap.add_argument("--route", action="append", default=[])
    ap.add_argument("--dev", default="smxlab0")
    a = ap.parse_args()
    psk, pin, sess = bytes.fromhex(a.psk_hex), bytes.fromhex(a.pin), os.urandom(16)
    carriers = [await Carrier.connect(a.host, a.port, psk, pin=pin, sess_id=sess, flags=0x01, proto=5)
                for _ in range(a.carriers)]
    for c in carriers:
        c.send(enc(FT["TUN_OPEN"], 0, json.dumps({"client": "geo-lab"}).encode()))
    _, cfg = await carriers[0].recv_type(FT["TUN_CONFIG"], timeout=10)
    cfg = json.loads(cfg)
    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
    fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", a.dev.encode(), IFF_TUN | IFF_NO_PI))
    for cmd in (["ip", "addr", "add", f"{cfg['ipv4']}/{cfg['prefix']}", "dev", a.dev],
                ["ip", "link", "set", a.dev, "mtu", str(cfg["mtu"]), "up"],
                *[["ip", "route", "replace", r, "dev", a.dev] for r in a.route]):
        subprocess.run(cmd, check=True)
    print(f"tun-client: {cfg['ipv4']} via {len(carriers)} carriers, routes {a.route}", flush=True)
    loop = asyncio.get_running_loop()

    def readable():
        while True:
            try:
                pkt = os.read(fd, 65535)
            except BlockingIOError:
                return
            if pkt and pkt[0] >> 4 == 4:
                carriers[flow_hash(pkt) % len(carriers)].send(enc(FT["IP"], 0, pkt))
    loop.add_reader(fd, readable)

    async def pump(c):
        while True:
            hdr = await c.reader.readexactly(7)
            t, sid, n = struct.unpack(HDR, hdr)
            payload = await c.reader.readexactly(n) if n else b""
            if t == FT["IP"]:
                os.write(fd, payload)
            elif t == FT["PING"]:
                c.send(enc(FT["PONG"], 0, payload[:64]))

    async def pinger():
        while True:
            await asyncio.sleep(12)
            for c in carriers:
                c.send(enc(FT["PING"], 0, b"lab"))
    await asyncio.gather(pinger(), *(pump(c) for c in carriers))


if __name__ == "__main__":
    asyncio.run(main())
