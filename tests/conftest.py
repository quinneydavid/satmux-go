import http.server
import os
import secrets
import signal
import socket
import socketserver
import subprocess
import sys
import threading
import time
import urllib.request

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import satmux  # noqa: E402


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, proc, timeout=10.0):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if proc.poll() is not None:
            raise RuntimeError(f"relay exited: {proc.stdout.read().decode(errors='replace')}")
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"port {port} never opened")


@pytest.fixture(scope="session")
def certdir(tmp_path_factory):
    d = tmp_path_factory.mktemp("relay-state")
    cert, key = satmux.ensure_cert(str(d))
    return {"dir": str(d), "cert": cert, "key": key, "pin": satmux.cert_pin_from_pem(cert)}


class Relay:
    def __init__(self, certdir, tmp_path, extra=(), keys=None):
        self.psk = secrets.token_bytes(32)
        self.keys = keys if keys is not None else {"alice": self.psk}
        self.keyring = os.path.join(str(tmp_path), f"keyring-{secrets.token_hex(4)}.txt")
        self.write_keys(self.keys)
        self.port, self.health = free_port(), free_port()
        self.pin = certdir["pin"]
        self.cert_der_hash = certdir["pin"]
        # SATMUX_RELAY=path/to/satmux-relay runs these tests against the Rust relay
        relay_cmd = [os.environ["SATMUX_RELAY"]] if os.environ.get("SATMUX_RELAY") else [sys.executable, os.path.join(ROOT, "satmux.py")]
        cmd = [*relay_cmd, "server", "--host", "127.0.0.1",
               "--port", str(self.port), "--keyring", self.keyring, "--cert", certdir["cert"],
               "--key", certdir["key"], "--health-port", str(self.health), "-v",
               *([] if "--geoip-url" in extra else ["--geoip-url", ""]), *extra]
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        wait_port(self.health, self.proc)
        self.extra_ports = []

    def write_keys(self, keys, expires=None):
        with open(self.keyring, "w") as f:
            for name, psk in keys.items():
                f.write(f"{name} {psk.hex()}" + (f" expires={expires[name]}" if expires and name in expires else "") + "\n")

    def metrics(self):
        body = urllib.request.urlopen(f"http://127.0.0.1:{self.health}/metrics", timeout=3).read().decode()
        out = {}
        for line in body.splitlines():
            k, v = line.rsplit(" ", 1)
            out[k.replace("satmux_", "")] = int(float(v))
        return out

    def hup(self):
        self.proc.send_signal(signal.SIGHUP)

    def stop(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        return self.proc.stdout.read().decode(errors="replace")


@pytest.fixture
def relay_factory(certdir, tmp_path):
    relays = []

    def make(*extra, keys=None):
        r = Relay(certdir, tmp_path, extra, keys)
        relays.append(r)
        return r

    yield make
    for r in relays:
        r.stop()


@pytest.fixture
def relay(relay_factory):
    return relay_factory("--allow-cidr", "127.0.0.0/8", "--tun", "--tun-backend", "loopback")


class EchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            d = self.request.recv(65536)
            if not d:
                break
            self.request.sendall(d)


class ThreadedTCP(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 256


class ThreadedHTTP(http.server.ThreadingHTTPServer):
    request_queue_size = 256


@pytest.fixture(scope="session")
def echo_server():
    srv = ThreadedTCP(("127.0.0.1", 0), EchoHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


BIG_TEXT = ("satmux compresses plaintext well. " * 3000).encode()


class HTTPHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/hello":
            body = b"hello from the ground\n"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/big":
            self.send_response(200)
            self.send_header("Content-Length", str(len(BIG_TEXT)))
            self.end_headers()
            self.wfile.write(BIG_TEXT)
        elif self.path == "/chunked":
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for part in (b"one,", b"two,", b"three"):
                self.wfile.write(f"{len(part):x}\r\n".encode() + part + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
        elif self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/hello")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/echo-header":
            body = (self.headers.get("X-Test", "") + "\n").encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()


@pytest.fixture(scope="session")
def hanging_port():
    """A local port whose accept backlog is full: new connects hang (SYNs are dropped)."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(0)
    port = srv.getsockname()[1]
    fillers = []
    for _ in range(8):
        c = socket.socket()
        c.setblocking(False)
        c.connect_ex(("127.0.0.1", port))
        fillers.append(c)
    time.sleep(0.2)
    probe = socket.socket()
    probe.settimeout(1.0)
    try:
        probe.connect(("127.0.0.1", port))
        hangs = False
    except OSError:
        hangs = True
    probe.close()
    if not hangs:
        pytest.skip("cannot make a hanging port on this kernel")
    yield port
    for c in fillers:
        c.close()
    srv.close()


@pytest.fixture(scope="session")
def http_server():
    srv = ThreadedHTTP(("127.0.0.1", 0), HTTPHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()
