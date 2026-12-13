"""The bundled laptop client (satmux.py client) end to end through a real relay: SOCKS5, HTTP CONNECT,
plain HTTP proxy, the 1-RTT gate, both on carrier v4 and on the legacy v3 port."""
import os
import socket
import struct
import subprocess
import sys
import time
import urllib.request

import pytest

from conftest import ROOT, free_port, wait_port

import satmux


def start_client(relay, extra, tmp_path):
    ports = {"socks": free_port(), "http": free_port(), "fast": free_port()}
    cmd = [sys.executable, os.path.join(ROOT, "satmux.py"), "client", "--carriers", "3",
           "--socks-port", str(ports["socks"]), "--http-port", str(ports["http"]), "--fast-port", str(ports["fast"]),
           "--gh-sock", os.path.join(str(tmp_path), "gh.sock"), "-v", *extra]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    wait_port(ports["fast"], proc)
    deadline = time.time() + 10
    while time.time() < deadline and relay.metrics().get("carriers_active", 0) < 3:
        time.sleep(0.1)
    return proc, ports


def socks_roundtrip(port, host, dport, payload):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    hb = host.encode()
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack("!H", dport))
    assert s.recv(10)[:2] == b"\x05\x00"     # answered locally at once (0-RTT open)
    s.sendall(payload)
    s.shutdown(socket.SHUT_WR)
    out = b""
    while True:
        d = s.recv(65536)
        if not d:
            break
        out += d
    s.close()
    return out


@pytest.fixture(params=["v5", "v4", "v3"])
def client(request, relay_factory, tmp_path):
    if request.param in ("v5", "v4"):
        relay = relay_factory("--allow-cidr", "127.0.0.0/8")
        uri = satmux.make_profile_uri("127.0.0.1", relay.port, relay.psk.hex(), relay.pin.hex(),
                                      proto=5 if request.param == "v5" else 0)
        proc, ports = start_client(relay, ["--profile", uri], tmp_path)
    else:
        if os.environ.get("SATMUX_RELAY"):
            pytest.skip("the Rust relay has no legacy v3 carrier")
        legacy = free_port()
        relay = relay_factory("--allow-cidr", "127.0.0.0/8", "--legacy-port", str(legacy))
        wait_port(legacy, relay.proc)
        proc, ports = start_client(relay, ["--legacy", "--host", "127.0.0.1", "--port", str(legacy),
                                           "--psk-hex", relay.psk.hex()], tmp_path)
    yield ports, relay, request.param
    proc.terminate()
    proc.wait(5)


def test_socks5(client, echo_server):
    ports, _, _ = client
    payload = os.urandom(100000)
    assert socks_roundtrip(ports["socks"], "127.0.0.1", echo_server, payload) == payload


def test_http_connect(client, echo_server):
    ports, _, _ = client
    s = socket.create_connection(("127.0.0.1", ports["http"]), timeout=5)
    s.sendall(f"CONNECT 127.0.0.1:{echo_server} HTTP/1.1\r\nHost: x\r\n\r\n".encode() + b"early-bytes")
    buf = b""
    while b"early-bytes" not in buf:
        buf += s.recv(4096)
    assert buf.startswith(b"HTTP/1.1 200")
    s.close()


def test_plain_http_proxy(client, http_server):
    ports, _, _ = client
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{ports['http']}"}))
    assert opener.open(f"http://127.0.0.1:{http_server}/hello", timeout=5).read() == b"hello from the ground\n"


def test_one_rtt_gate(client, http_server):
    ports, relay, version = client
    for path, body in (("/hello", b"hello from the ground\n"), ("/chunked", b"one,two,three")):
        url = f"http://127.0.0.1:{ports['fast']}/http://127.0.0.1:{http_server}{path}"
        r = urllib.request.urlopen(url, timeout=10)
        assert r.read() == body
        assert r.headers["X-Satmux"] == "1-RTT-Ground-TLS"
    if version == "v3":
        assert relay.metrics()["handshakes_ok_v3"] >= 3


def test_client_refuses_wrong_pin(relay_factory, tmp_path):
    relay = relay_factory("--allow-cidr", "127.0.0.0/8")
    uri = satmux.make_profile_uri("127.0.0.1", relay.port, relay.psk.hex(), "ab" * 32)
    port = free_port()
    proc = subprocess.Popen([sys.executable, os.path.join(ROOT, "satmux.py"), "client", "--profile", uri,
                             "--carriers", "1", "--socks-port", str(port), "--http-port", str(free_port()),
                             "--fast-port", str(free_port()), "--gh-sock", "", "-v"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    time.sleep(2.5)
    proc.terminate()
    out = proc.communicate(timeout=5)[0].decode()
    assert "does not match the pin" in out
    assert relay.metrics().get("handshakes_ok", 0) == 0


def test_client_falls_back_to_the_alt_port(relay_factory, tmp_path, echo_server):
    """Profile port closed (e.g. a cabin blocking or proxying 443): carriers come up on the alt port."""
    relay = relay_factory("--allow-cidr", "127.0.0.0/8")
    dead = free_port()
    uri = satmux.make_profile_uri("localhost", dead, relay.psk.hex(), relay.pin.hex(), proto=5, alt_ports=[relay.port])
    assert satmux.parse_profile_uri(uri)["alt_ports"] == [relay.port]
    proc, ports = start_client(relay, ["--profile", uri], tmp_path)
    try:
        assert socks_roundtrip(ports["socks"], "127.0.0.1", echo_server, b"via the alt port") == b"via the alt port"
        assert relay.metrics()["handshakes_v5"] >= 1
    finally:
        proc.terminate()
        out = proc.communicate(timeout=5)[0].decode()
    assert f"port {dead} did not connect" in out


def test_client_picks_a_relay_that_answers_with_its_own_key(relay_factory, tmp_path, echo_server):
    """A profile with several relays and per-relay keys: the profile's own relay is down, the client
    uses the next one, which only knows the key derived for its name."""
    master = os.urandom(32)
    live = relay_factory("--allow-cidr", "127.0.0.0/8", keys={"phone": satmux.relay_key(master, "localhost")})
    dead = free_port()
    uri = satmux.make_profile_uri("127.0.0.1", dead, master.hex(), live.pin.hex(), proto=5, kd=True,
                                  relays=[("localhost", live.port, live.pin.hex())])
    proc, ports = start_client(live, ["--profile", uri], tmp_path)
    try:
        assert socks_roundtrip(ports["socks"], "127.0.0.1", echo_server, b"per-relay key") == b"per-relay key"
    finally:
        proc.terminate()
        out = proc.communicate(timeout=5)[0].decode()
    assert "relay 127.0.0.1: no answer" in out and f"using relay localhost:{live.port}" in out


def test_a_relay_rejects_a_key_derived_for_another_name(relay_factory, tmp_path):
    master = os.urandom(32)
    relay = relay_factory("--allow-cidr", "127.0.0.0/8", keys={"phone": satmux.relay_key(master, "nl.example")})
    uri = satmux.make_profile_uri("localhost", relay.port, master.hex(), relay.pin.hex(), proto=5, kd=True)
    port = free_port()
    proc = subprocess.Popen([sys.executable, os.path.join(ROOT, "satmux.py"), "client", "--profile", uri,
                             "--carriers", "1", "--socks-port", str(port), "--http-port", str(free_port()),
                             "--fast-port", str(free_port()), "--gh-sock", "", "-v"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    time.sleep(2.5)
    proc.terminate()
    proc.communicate(timeout=5)
    assert relay.metrics().get("handshakes_ok", 0) == 0
