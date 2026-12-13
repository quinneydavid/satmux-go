#!/usr/bin/env python3
"""Relay CPU benchmark: CPU seconds the relay process spends per GB carried and per connection
opened, in stream mode (the satmux client's SOCKS port to a local origin) and packet mode (UDP
packets over a carrier to the relay's loopback backend). Runs everything on this machine.

    python3 scripts/bench/relay_cpu.py [--gb 0.5] [--opens 2000] [--packets 100000] [--json out.json]

The relay's CPU is read from /proc/<pid>/stat around each workload, so the client, the origin and
this script do not count. Packet mode on the loopback backend also pays for building the echo
(IP and UDP checksums in Python); a real TUN leaves that to the kernel, so packet numbers are an
upper bound for the Python relay.
"""
import argparse
import asyncio
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))
import satmux  # noqa: E402
from wire import FT, Carrier, enc, udp_packet  # noqa: E402

TICK = os.sysconf("SC_CLK_TCK")


def cpu_seconds(pid):
    with open(f"/proc/{pid}/stat") as f:
        parts = f.read().rsplit(")", 1)[1].split()
    return (int(parts[11]) + int(parts[12])) / TICK   # utime + stime


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_port(port, proc, timeout=15):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if proc.poll() is not None:
            raise RuntimeError(proc.stdout.read().decode(errors="replace"))
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(port)


# ---------------------------------------------------------------- the origin: bytes on request
def origin(port, stop):
    """Plain TCP: reads one line "<n>\\n", answers n bytes, closes. Cheap, so the relay dominates."""
    blob = os.urandom(1 << 20)
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(512)
    srv.settimeout(0.5)

    def serve(c):
        try:
            line = b""
            while not line.endswith(b"\n"):
                d = c.recv(64)
                if not d:
                    return
                line += d
            n = int(line)
            while n > 0:
                k = min(n, len(blob))
                c.sendall(blob[:k])
                n -= k
        except OSError:
            pass
        finally:
            c.close()

    while not stop.is_set():
        try:
            c, _ = srv.accept()
        except socket.timeout:
            continue
        threading.Thread(target=serve, args=(c,), daemon=True).start()
    srv.close()


def socks_get(socks_port, origin_port, nbytes):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=60)
    s.sendall(b"\x05\x01\x00")
    s.recv(2)
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", origin_port))
    s.recv(10)
    s.sendall(f"{nbytes}\n".encode())
    got = 0
    while True:
        d = s.recv(1 << 18)
        if not d:
            break
        got += len(d)
    s.close()
    return got


def run_parallel(n_workers, jobs):
    out = []
    lock = threading.Lock()
    it = iter(jobs)

    def worker():
        while True:
            with lock:
                job = next(it, None)
            if job is None:
                return
            r = job()
            with lock:
                out.append(r)

    ts = [threading.Thread(target=worker) for _ in range(n_workers)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return out


# ---------------------------------------------------------------- packet mode
async def packets(relay_port, psk, count, size, window=256):
    c = await Carrier.connect("127.0.0.1", relay_port, psk, flags=1)
    c.send(enc(FT["TUN_OPEN"], 0, json.dumps({"client": "bench"}).encode()))
    _, cfg = await c.recv_type(FT["TUN_CONFIG"])
    me = bytes(int(x) for x in json.loads(cfg)["ipv4"].split("."))
    dst = bytes([198, 51, 100, 7])
    pkt = udp_packet(me, dst, 40000, 9, b"x" * (size - 28))
    sent = recvd = 0
    while recvd < count:
        while sent < count and sent - recvd < window:
            c.send(enc(FT["IP"], 0, pkt))
            sent += 1
        await c.writer.drain()
        ftype, _, _ = await c.recv(timeout=10)
        if ftype == FT["IP"]:
            recvd += 1
    c.close()
    return recvd


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gb", type=float, default=0.5, help="stream-mode bulk download, GB")
    ap.add_argument("--streams", type=int, default=8)
    ap.add_argument("--opens", type=int, default=2000, help="small stream opens")
    ap.add_argument("--packets", type=int, default=100000)
    ap.add_argument("--size", type=int, default=1200, help="packet size, bytes")
    ap.add_argument("--carriers", type=int, default=6)
    ap.add_argument("--relay-cmd", default="", help="run this relay instead of satmux.py server (e.g. a Go build)")
    ap.add_argument("--json", default="")
    a = ap.parse_args()

    tmp = tempfile.mkdtemp(prefix="relay-cpu-")
    cert, key = satmux.ensure_cert(tmp)
    pin = satmux.cert_pin_from_pem(cert)
    psk = os.urandom(32)
    keyring = os.path.join(tmp, "keyring.txt")
    with open(keyring, "w") as f:
        f.write(f"bench {psk.hex()}\n")
    rport, health, oport = free_port(), free_port(), free_port()
    base = a.relay_cmd.split() if a.relay_cmd else [sys.executable, os.path.join(ROOT, "satmux.py")]
    relay = subprocess.Popen(base + ["server", "--host", "127.0.0.1", "--port", str(rport), "--keyring", keyring,
                                     "--cert", cert, "--key", key, "--health-port", str(health), "--geoip-url", "",
                                     "--allow-cidr", "127.0.0.0/8", "--allow-private", "--tun", "--tun-backend", "loopback"],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    wait_port(health, relay)
    stop = threading.Event()
    threading.Thread(target=origin, args=(oport, stop), daemon=True).start()
    socks, httpp, fast = free_port(), free_port(), free_port()
    uri = satmux.make_profile_uri("127.0.0.1", rport, psk.hex(), pin.hex(), proto=5)
    client = subprocess.Popen([sys.executable, os.path.join(ROOT, "satmux.py"), "client", "--profile", uri,
                               "--carriers", str(a.carriers), "--socks-port", str(socks), "--http-port", str(httpp),
                               "--fast-port", str(fast), "--gh-sock", os.path.join(tmp, "gh.sock")],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    wait_port(fast, client)
    time.sleep(2)   # carriers up
    res = {"relay": "custom" if a.relay_cmd else "python", "cpus": os.cpu_count()}
    try:
        # stream mode, bulk
        total = int(a.gb * 1e9)
        per = total // a.streams
        c0, t0 = cpu_seconds(relay.pid), time.time()
        got = sum(run_parallel(a.streams, [lambda: socks_get(socks, oport, per)] * a.streams))
        c1, t1 = cpu_seconds(relay.pid), time.time()
        res["stream_bulk"] = {"bytes": got, "seconds": round(t1 - t0, 2), "mbps": round(got * 8 / (t1 - t0) / 1e6),
                              "relay_cpu_s": round(c1 - c0, 2), "cpu_s_per_gb": round((c1 - c0) / (got / 1e9), 2)}
        # stream mode, many small opens
        c0, t0 = cpu_seconds(relay.pid), time.time()
        n = len(run_parallel(32, [lambda: socks_get(socks, oport, 2000)] * a.opens))
        c1, t1 = cpu_seconds(relay.pid), time.time()
        res["stream_opens"] = {"opens": n, "seconds": round(t1 - t0, 2), "per_s": round(n / (t1 - t0)),
                               "relay_cpu_s": round(c1 - c0, 2), "cpu_ms_per_open": round((c1 - c0) * 1000 / n, 3)}
        # packet mode
        c0, t0 = cpu_seconds(relay.pid), time.time()
        n = asyncio.run(packets(rport, psk, a.packets, a.size))
        c1, t1 = cpu_seconds(relay.pid), time.time()
        moved = n * a.size * 2
        res["packets"] = {"packets": n, "size": a.size, "seconds": round(t1 - t0, 2), "pps": round(n / (t1 - t0)),
                          "relay_cpu_s": round(c1 - c0, 2), "cpu_us_per_packet": round((c1 - c0) * 1e6 / (n * 2), 1),
                          "cpu_s_per_gb": round((c1 - c0) / (moved / 1e9), 2)}
    finally:
        stop.set()
        for p in (client, relay):
            p.send_signal(signal.SIGINT)   # a profiler wrapping the relay writes its output on SIGINT
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
    print(json.dumps(res, indent=1))
    if a.json:
        with open(a.json, "w") as f:
            json.dump(res, f, indent=1)


if __name__ == "__main__":
    main()
