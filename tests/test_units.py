import json
import os
import struct
import zlib

import pytest

import satmux
from wire import client_mac, hello5, icmp_echo, server_mac, server_mac5, udp_packet

VECTORS = os.path.join(os.path.dirname(__file__), "vectors", "v4.json")


def test_bounded_inflate_refuses_bombs():
    assert satmux.bounded_inflate(zlib.compress(b"a" * 1000), 1000) == b"a" * 1000
    with pytest.raises(satmux.ProtocolError):
        satmux.bounded_inflate(zlib.compress(b"a" * 1001), 1000)
    with pytest.raises(satmux.ProtocolError):
        satmux.bounded_inflate(b"not zlib", 1000)


def test_keyring_parse_and_expiry(tmp_path):
    p = tmp_path / "k"
    p.write_text("# comment\nalice " + "11" * 32 + "\nbob " + "22" * 16 + " expires=2001-01-01\n")
    k = satmux.Keyring(str(p))
    assert [n for n, _ in k.active()] == ["alice"]
    assert k.is_active("alice") and not k.is_active("bob")
    with pytest.raises(ValueError):
        satmux.Keyring.parse("short " + "11" * 8)
    with pytest.raises(ValueError):
        satmux.Keyring("", "")


def test_egress_policy():
    pol = satmux.EgressPolicy()
    for ip in ("127.0.0.1", "10.1.2.3", "192.168.0.1", "169.254.169.254", "100.64.0.1", "::1", "fe80::1",
               "fc00::1", "224.0.0.1", "0.0.0.0", "::ffff:127.0.0.1"):
        assert not pol.ip_allowed(ip), ip
    for ip in ("8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"):
        assert pol.ip_allowed(ip), ip
    assert not pol.port_allowed(25) and pol.port_allowed(443)
    pol2 = satmux.EgressPolicy(allow_cidrs=["198.51.100.0/24"], deny_cidrs=["8.8.8.0/24"])
    assert pol2.ip_allowed("198.51.100.9") and not pol2.ip_allowed("8.8.8.8")
    assert satmux.EgressPolicy(allow_private=True).ip_allowed("192.0.2.1")


def test_token_bucket():
    b = satmux.TokenBucket(rate=0.0, burst=2)
    assert b.take() and b.take() and not b.take()


def test_profile_uri_roundtrip():
    uri = satmux.make_profile_uri("relay.example.net", 8444, "ab" * 32, "cd" * 32, "my laptop")
    p = satmux.parse_profile_uri(uri)
    assert p == {"host": "relay.example.net", "port": 8444, "psk": bytes.fromhex("ab" * 32),
                 "pin": bytes.fromhex("cd" * 32), "name": "my laptop", "proto": 4, "alt_ports": [],
                 "kd": False, "relays": []}
    assert satmux.parse_profile_uri(satmux.make_profile_uri("r.example", 443, "ab" * 32, "cd" * 32, proto=5))["proto"] == 5
    p6 = satmux.parse_profile_uri(satmux.make_profile_uri("2001:db8::1", 9000, "ab" * 32, "cd" * 32))
    assert p6["host"] == "2001:db8::1" and p6["port"] == 9000
    with pytest.raises(ValueError):
        satmux.parse_profile_uri("satmux://abcd@h:1?pin=00")
    with pytest.raises(ValueError):
        satmux.parse_profile_uri(f"satmux://{'ab' * 32}@h:1?pin={'cd' * 32}&proto=9")


def test_relay_keys_and_multi_relay_profiles():
    master = bytes(range(32))
    a, b = satmux.relay_key(master, "relay.example.net"), satmux.relay_key(master, "nl.relay.example.net")
    assert len(a) == 32 and a != b and a != master
    assert satmux.relay_key(master, "Relay.Example.NET.") == a        # case and trailing dot do not matter
    uri = satmux.make_profile_uri("relay.example.net", 443, master.hex(), "cd" * 32, proto=5, kd=True,
                                  relays=[("nl.relay.example.net", 443, "ef" * 32), ("2001:db8::9", 8444, "01" * 32)])
    p = satmux.parse_profile_uri(uri)
    assert p["kd"] and [r["host"] for r in p["relays"]] == ["nl.relay.example.net", "2001:db8::9"]
    eps = satmux.profile_endpoints(p)
    assert [(e["host"], e["port"]) for e in eps] == [("relay.example.net", 443), ("nl.relay.example.net", 443),
                                                     ("2001:db8::9", 8444)]
    assert eps[0]["psk"] == a and eps[1]["psk"] == b and eps[1]["pin"] == bytes.fromhex("ef" * 32)
    plain = satmux.profile_endpoints(satmux.parse_profile_uri(
        satmux.make_profile_uri("r.example", 443, master.hex(), "cd" * 32)))
    assert plain[0]["psk"] == master                                  # old profiles: the key as it is
    for bad in ("nl.example:443", "nl.example~" + "ef" * 32, "nl.example:99999~" + "ef" * 32, "nl.example:443~abcd"):
        with pytest.raises(ValueError):
            satmux.parse_profile_uri(f"satmux://{'ab' * 32}@h:1?pin={'cd' * 32}&relay={bad}")


def test_choose_relay_takes_the_fastest_that_answers(monkeypatch):
    import asyncio
    times = {"a.example": None, "b.example": 180.0, "c.example": 95.0}

    async def fake_probe(ep, ports, proto, timeout=8.0):
        ms = times[ep["host"]]
        return (ms, ports[-1]) if ms is not None else (None, None)
    monkeypatch.setattr(satmux, "probe_relay", fake_probe)
    eps = [{"host": h, "port": 443, "pin": b"", "psk": b""} for h in times]
    chosen = asyncio.run(satmux.choose_relay(eps, [8444], 5))
    assert chosen["host"] == "c.example" and chosen["port"] == 8444
    times["b.example"] = times["c.example"] = None
    with pytest.raises(SystemExit):
        asyncio.run(satmux.choose_relay(eps, [], 5))


def test_loopback_reply_checksums():
    ping = icmp_echo(bytes([192, 0, 2, 2]), bytes([8, 8, 8, 8]))
    rep = satmux.loopback_reply(ping)
    assert satmux.ip_checksum(rep[:20]) == 0 and satmux.ip_checksum(rep[20:]) == 0
    u = satmux.loopback_reply(udp_packet(bytes([192, 0, 2, 2]), bytes([1, 1, 1, 1]), 5000, 53, b"x"))
    assert struct.unpack("!HH", u[20:24]) == (53, 5000)
    assert satmux.loopback_reply(b"\x60" + b"\x00" * 39) is None


def test_flow_hash_is_symmetric():
    a = udp_packet(bytes([192, 0, 2, 2]), bytes([1, 1, 1, 1]), 5000, 53, b"x")
    b = udp_packet(bytes([1, 1, 1, 1]), bytes([192, 0, 2, 2]), 53, 5000, b"y")
    assert satmux.flow_hash(a) == satmux.flow_hash(b)


def make_vectors():
    """Deterministic vectors shared with the Swift tests (apple/SatmuxKit/Tests). Regenerate with
    `python3 tests/test_units.py --write` after a deliberate protocol change."""
    psk = bytes(range(32))
    nonce = bytes(range(100, 132))
    sess = bytes(range(200, 216))
    cert = bytes.fromhex("5a" * 32)
    ping = icmp_echo(bytes([192, 0, 2, 2]), bytes([8, 8, 8, 8]), ident=7, seq=9, data=b"vector")
    udp = udp_packet(bytes([192, 0, 2, 2]), bytes([1, 1, 1, 1]), 40000, 53, b"dns?")
    return {
        "psk": psk.hex(), "server_nonce": nonce.hex(), "session_id": sess.hex(), "cert_sha256": cert.hex(),
        "client_hello_flags0": (b"SMX4" + bytes([4, 0]) + sess + satmux.v4_client_mac(psk, nonce, 0, sess, cert)).hex(),
        "client_hello_flags1": (b"SMX4" + bytes([4, 1]) + sess + satmux.v4_client_mac(psk, nonce, 1, sess, cert)).hex(),
        "server_mac": satmux.v4_server_mac(psk, nonce, sess, cert).hex(),
        "v5": {
            "time": 1767225600, "client_nonce": bytes(range(50, 66)).hex(),
            "client_hello_flags1": satmux.v5_client_hello(psk, 1, sess, cert, 1767225600, bytes(range(50, 66)))[0].hex(),
            "server_mac": satmux.v5_server_mac(psk, bytes(range(50, 66)), sess, cert).hex(),
        },
        "frames": [
            {"type": 1, "sid": 1, "payload": (b"example.com\x00" + struct.pack("!H", 443)).hex(),
             "wire": satmux.frame(1, 1, b"example.com\x00" + struct.pack("!H", 443)).hex()},
            {"type": 8, "sid": 0, "payload": struct.pack("!d", 1.5).hex(), "wire": satmux.frame(8, 0, struct.pack("!d", 1.5)).hex()},
            {"type": 14, "sid": 0, "payload": ping.hex(), "wire": satmux.frame(14, 0, ping).hex()},
            {"type": 6, "sid": 4294967295, "payload": "", "wire": satmux.frame(6, 0xFFFFFFFF).hex()},
        ],
        "packets": [
            {"hex": ping.hex(), "proto": 1, "src": "192.0.2.2", "dst": "8.8.8.8", "flow_hash": satmux.flow_hash(ping),
             "loopback_reply": satmux.loopback_reply(ping).hex()},
            {"hex": udp.hex(), "proto": 17, "src": "192.0.2.2", "dst": "1.1.1.1", "flow_hash": satmux.flow_hash(udp),
             "loopback_reply": satmux.loopback_reply(udp).hex()},
        ],
        "profiles": [
            {"uri": satmux.make_profile_uri("relay.example.net", 8444, psk.hex(), cert.hex(), "Laptop"),
             "host": "relay.example.net", "port": 8444, "name": "Laptop", "proto": 4, "alt_ports": []},
            {"uri": satmux.make_profile_uri("2001:db8::7", 9443, psk.hex(), cert.hex()),
             "host": "2001:db8::7", "port": 9443, "name": "", "proto": 4, "alt_ports": []},
            {"uri": satmux.make_profile_uri("relay.example.net", 443, psk.hex(), cert.hex(), "Phone", proto=5,
                                            alt_ports=[8444]),
             "host": "relay.example.net", "port": 443, "name": "Phone", "proto": 5, "alt_ports": [8444]},
            {"uri": satmux.make_profile_uri("relay.example.net", 443, psk.hex(), cert.hex(), "Phone", proto=5,
                                            alt_ports=[8444], kd=True,
                                            relays=[("nl.relay.example.net", 443, "6b" * 32), ("2001:db8::9", 8444, "7c" * 32)]),
             "host": "relay.example.net", "port": 443, "name": "Phone", "proto": 5, "alt_ports": [8444], "kd": True,
             "relays": [{"host": "nl.relay.example.net", "port": 443, "pin": "6b" * 32},
                        {"host": "2001:db8::9", "port": 8444, "pin": "7c" * 32}],
             "relay_keys": {"relay.example.net": satmux.relay_key(psk, "relay.example.net").hex(),
                            "nl.relay.example.net": satmux.relay_key(psk, "nl.relay.example.net").hex(),
                            "2001:db8::9": satmux.relay_key(psk, "2001:db8::9").hex()}},
        ],
        "tun_config": {"ipv4": "192.0.2.2", "prefix": 24, "gateway": "192.0.2.1", "dns": ["1.1.1.1", "9.9.9.9"],
                       "mtu": 1380, "ipv6": None, "stats_url": "http://192.0.2.1:8445/"},
    }


def test_vectors_file_is_current():
    with open(VECTORS) as f:
        assert json.load(f) == json.loads(json.dumps(make_vectors())), "run: python3 tests/test_units.py --write"


def test_reference_client_agrees_with_relay_code():
    v = make_vectors()
    psk, nonce, sess, cert = (bytes.fromhex(v[k]) for k in ("psk", "server_nonce", "session_id", "cert_sha256"))
    assert client_mac(psk, nonce, 0, sess, cert).hex() == v["client_hello_flags0"][-64:]
    assert server_mac(psk, nonce, sess, cert).hex() == v["server_mac"]
    v5 = v["v5"]
    hello, _ = hello5(psk, 1, sess, cert, v5["time"], bytes.fromhex(v5["client_nonce"]))
    assert hello.hex() == v5["client_hello_flags1"]
    assert server_mac5(psk, bytes.fromhex(v5["client_nonce"]), sess, cert).hex() == v5["server_mac"]


def test_profile_command_reprints_an_existing_key(tmp_path):
    """After a move (new address, port 443) the same key and pin get a new profile; no new key."""
    import subprocess
    import sys
    state = str(tmp_path / "state")
    py = [sys.executable, os.path.join(os.path.dirname(__file__), "..", "satmux.py")]
    out = subprocess.run(py + ["keygen", "--state-dir", state, "--name", "phone", "--host", "192.0.2.5"],
                         capture_output=True, text=True, check=True).stdout
    first = satmux.parse_profile_uri(out.split("profile: ")[1].strip())
    assert first["proto"] == 5 and first["port"] == 8444
    again = subprocess.run(py + ["profile", "phone", "--state-dir", state, "--host", "relay.example.net", "--port", "443"],
                           capture_output=True, text=True, check=True).stdout.strip()
    p = satmux.parse_profile_uri(again)
    assert (p["host"], p["port"], p["proto"], p["name"]) == ("relay.example.net", 443, 5, "phone")
    assert p["psk"] == first["psk"] and p["pin"] == first["pin"]
    missing = subprocess.run(py + ["profile", "tablet", "--state-dir", state, "--host", "x"], capture_output=True, text=True)
    assert missing.returncode != 0 and "no key named 'tablet'" in missing.stderr


def test_keygen_keeps_device_keys_off_the_keyring(tmp_path):
    """New keys: the relay's keyring holds only the key derived for its name; the device key stays in
    devices.txt; another relay gets its own derived keyring; a new name re-derives this relay's key."""
    import subprocess
    import sys
    state = str(tmp_path / "state")
    py = [sys.executable, os.path.join(os.path.dirname(__file__), "..", "satmux.py")]

    def run(*a):
        return subprocess.run(py + list(a), capture_output=True, text=True, check=True)
    out = run("keygen", "--state-dir", state, "--name", "phone", "--host", "relay.example.net", "--port", "443",
              "--alt-port", "8444", "--relay", "nl.relay.example.net:443~" + "ef" * 32).stdout
    assert "psk:" not in out
    prof = satmux.parse_profile_uri(out.split("profile: ")[1].strip())
    master = prof["psk"]
    assert prof["kd"] and prof["relays"][0]["host"] == "nl.relay.example.net"

    def keyring():
        with open(os.path.join(state, "keyring.txt")) as f:
            return dict(line.split()[:2] for line in f if line.strip())
    assert keyring()["phone"] == satmux.relay_key(master, "relay.example.net").hex()
    assert master.hex() not in open(os.path.join(state, "keyring.txt")).read()
    assert master.hex() in open(os.path.join(state, "devices.txt")).read()
    assert oct(os.stat(os.path.join(state, "devices.txt")).st_mode & 0o777) == "0o600"

    derived = run("derive-keyring", "--state-dir", state, "--relay-name", "nl.relay.example.net").stdout
    assert derived == f"phone {satmux.relay_key(master, 'nl.relay.example.net').hex()}\n"

    moved = run("profile", "phone", "--state-dir", state, "--host", "satmux.example.org", "--port", "443")
    p = satmux.parse_profile_uri(moved.stdout.strip())
    assert p["kd"] and p["psk"] == master and "re-derived" in moved.stderr
    assert keyring()["phone"] == satmux.relay_key(master, "satmux.example.org").hex()

    plain = run("keygen", "--state-dir", state, "--name", "old", "--host", "relay.example.net", "--no-derive").stdout
    pp = satmux.parse_profile_uri(plain.split("profile: ")[1].strip())
    assert not pp["kd"] and keyring()["old"] == pp["psk"].hex()


if __name__ == "__main__":
    import sys
    if "--write" in sys.argv:
        os.makedirs(os.path.dirname(VECTORS), exist_ok=True)
        with open(VECTORS, "w") as f:
            json.dump(make_vectors(), f, indent=2)
            f.write("\n")
        print("wrote", VECTORS)


def test_stream_compression_skips_tls_and_incompressible_data():
    import satmux as sm
    assert sm.StreamCompression(443).level == 0
    zc = sm.StreamCompression(80)
    assert zc.level == sm.STREAM_ZLIB_LEVEL
    zc.first(b"\x16\x03\x01\x02\x00" + b"x" * 300)       # a TLS ClientHello
    assert zc.level == 0
    cc = sm.CarrierConn(1, None, None, is_server=True)
    zc = sm.StreamCompression(22)
    noise = os.urandom(4096)
    for _ in range(2):
        buf = cc.pack_data(1, noise, level=zc.level)
        assert buf[0] == sm.FT_DATA_RAW
        zc.sent(buf)
    assert zc.level == 0                                  # gave up after two misses
    zc = sm.StreamCompression(80)
    text = b"<p>hello world</p>" * 400
    buf = cc.pack_data(1, text, level=zc.level)
    zc.sent(buf)
    assert buf[0] == sm.FT_DATA_ZLIB and zc.level == sm.STREAM_ZLIB_LEVEL
