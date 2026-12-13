#!/usr/bin/env python3
"""Runs the Swift client core (satmux-probe) against a real satmux.py relay.

Starts a relay (packet mode with the loopback backend, loopback targets allowed), a local echo
server and a TLS-terminating proxy (Linux has no Network.framework: the proxy does TLS and checks
the pin, the probe speaks the handshake (v5 by default, SATMUX_PROBE_PROTO=4 for v4) and frames
through it), then runs the probe command
given on the command line with {profile}, {connect} (the proxy), {relay} (the relay itself, for
clients that do TLS: --transport nw on macOS) and {echo} filled in."""
import asyncio
import hashlib
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import satmux  # noqa: E402


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def echo_server(port):
    srv = socket.create_server(("127.0.0.1", port))

    def serve(conn):
        with conn:
            while True:
                d = conn.recv(65536)
                if not d:
                    break
                conn.sendall(d)

    def loop():
        while True:
            c, _ = srv.accept()
            threading.Thread(target=serve, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()


def tls_terminator(listen_port, relay_port, pin, alpn):
    async def handle(lr, lw):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.set_alpn_protocols([alpn])
        rr, rw = await asyncio.open_connection("127.0.0.1", relay_port, ssl=ctx, server_hostname="")
        der = rw.get_extra_info("ssl_object").getpeercert(binary_form=True)
        if hashlib.sha256(der).digest() != pin:
            lw.close()
            rw.close()
            return

        async def pipe(r, w):
            try:
                while True:
                    d = await r.read(65536)
                    if not d:
                        break
                    w.write(d)
                    await w.drain()
            except Exception:
                pass
            finally:
                w.close()
        await asyncio.gather(pipe(lr, rw), pipe(rr, lw))

    async def main():
        srv = await asyncio.start_server(handle, "127.0.0.1", listen_port)
        await srv.serve_forever()
    threading.Thread(target=lambda: asyncio.run(main()), daemon=True).start()


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: probe_harness.py <probe command with {profile} {connect} {echo}>")
    state = tempfile.mkdtemp(prefix="satmux-probe-", dir=os.environ.get("TMPDIR"))
    cert, key = satmux.ensure_cert(state)
    pin = satmux.cert_pin_from_pem(cert)
    psk = os.urandom(32).hex()
    relay_port, health, term_port, echo_port = free_port(), free_port(), free_port(), free_port()
    # SATMUX_RELAY=path/to/satmux-relay runs the probe against the Rust relay
    relay_cmd = [os.environ["SATMUX_RELAY"]] if os.environ.get("SATMUX_RELAY") else \
        [sys.executable, os.path.join(os.path.dirname(HERE), "satmux.py")]
    relay = subprocess.Popen([*relay_cmd, "server",
                              "--host", "127.0.0.1", "--port", str(relay_port), "--psk-hex", psk,
                              "--cert", cert, "--key", key, "--health-port", str(health),
                              "--allow-cidr", "127.0.0.0/8", "--tun", "--tun-backend", "loopback", "--geoip-url", ""])
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", health), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        echo_server(echo_port)
        proto = int(os.environ.get("SATMUX_PROBE_PROTO", "5"))
        tls_terminator(term_port, relay_port, pin, "http/1.1" if proto == 5 else "satmux/4")
        profile = satmux.make_profile_uri("relay.invalid", 8444, psk, pin.hex(), "probe", proto=proto if proto == 5 else 0)
        cmd = [a.format(profile=profile, connect=f"127.0.0.1:{term_port}", echo=f"127.0.0.1:{echo_port}",
                        relay=f"127.0.0.1:{relay_port}")
               for a in sys.argv[1:]]
        rc = subprocess.run(cmd, timeout=180).returncode
        print(urllib_metrics(health))
        sys.exit(rc)
    finally:
        relay.terminate()
        relay.wait(5)


def urllib_metrics(port):
    import urllib.request
    body = urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=3).read().decode()
    keep = ("handshakes_ok", "handshakes_v", "tun_packets", "streams_opened", "tun_drops", "protocol_errors")
    return "relay metrics: " + ", ".join(ln for ln in body.splitlines() if ln.replace("satmux_", "").startswith(keep))


if __name__ == "__main__":
    main()
