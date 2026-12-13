"""Conformance tests: the reference client in wire.py against a real satmux.py relay process."""
import asyncio
import json
import os
import struct
import time
import zlib

import pytest

from wire import FT, Carrier, HandshakeRejected, enc, tls_open, icmp_echo, open_payload, tcp_syn, udp_packet


def run(coro):
    return asyncio.run(coro)


# ---------- carrier open / auth ----------

def test_handshake_and_server_info(relay):
    async def go():
        c = await Carrier.connect("127.0.0.1", relay.port, relay.psk, relay.pin)
        assert c.info["server"].startswith("satmux/")
        assert {"stream", "fetch", "tun"} <= set(c.info["features"])
        assert c.info["ping_interval"] > 0 and c.info["idle_timeout"] > c.info["ping_interval"]
        c.close()
    run(go())


def test_wrong_psk_is_rejected_without_server_mac(relay):
    async def go():
        with pytest.raises(HandshakeRejected):
            await Carrier.connect("127.0.0.1", relay.port, os.urandom(32), relay.pin)
    run(go())
    assert relay.metrics()["handshakes_failed"] >= 1


def test_mac_is_bound_to_relay_certificate(relay):
    """A client that saw a different certificate (interception) computes a MAC the relay refuses."""
    async def go():
        with pytest.raises(HandshakeRejected):
            await Carrier.connect("127.0.0.1", relay.port, relay.psk, mac_cert_hash=b"\x00" * 32)
    run(go())


def test_pin_mismatch_aborts_before_sending_credentials(relay):
    async def go():
        with pytest.raises(HandshakeRejected):
            await Carrier.connect("127.0.0.1", relay.port, relay.psk, pin=b"\x11" * 32)
    run(go())
    assert relay.metrics().get("handshakes_failed", 0) == 0


def test_garbage_after_v4_greeting_counts_as_failure(relay):
    async def go():
        r, w = await tls_open("127.0.0.1", relay.port, ["satmux/4"])
        await r.readexactly(36)
        w.write(b"XXXX" + b"\x00" * 50)
        await w.drain()
        assert await r.read() == b""
    run(go())
    assert relay.metrics()["handshakes_failed"] >= 1


def test_repeated_bad_keys_ban_the_address(relay_factory):
    r = relay_factory("--max-auth-failures", "2", "--ban-seconds", "60")

    async def go():
        for _ in range(2):
            with pytest.raises(HandshakeRejected):
                await Carrier.connect("127.0.0.1", r.port, os.urandom(32))
        with pytest.raises((HandshakeRejected, ConnectionError, OSError, asyncio.IncompleteReadError)):
            await Carrier.connect("127.0.0.1", r.port, r.psk)   # right key, but banned now
    run(go())
    m = r.metrics()
    assert m["bans"] == 1 and m["handshakes_refused"] >= 1


def test_dropped_handshakes_do_not_ban(relay_factory):
    r = relay_factory("--max-auth-failures", "2")

    async def go():
        for _ in range(4):
            rd, w = await asyncio.open_connection("127.0.0.1", r.port)
            w.close()
        await asyncio.sleep(0.3)
        c = await Carrier.connect("127.0.0.1", r.port, r.psk)
        c.close()
    run(go())
    assert r.metrics().get("bans", 0) == 0


def test_carriers_per_key_limit(relay_factory):
    r = relay_factory("--max-carriers-per-key", "2")

    async def go():
        a = await Carrier.connect("127.0.0.1", r.port, r.psk)
        b = await Carrier.connect("127.0.0.1", r.port, r.psk)
        with pytest.raises(HandshakeRejected):
            await Carrier.connect("127.0.0.1", r.port, r.psk)
        a.close()
        b.close()
    run(go())


# ---------- PSK rotation ----------

def test_rotation_two_keys_then_revoke_old(relay_factory):
    old, new = os.urandom(32), os.urandom(32)
    r = relay_factory(keys={"old": old, "new": new})

    async def go():
        c_old = await Carrier.connect("127.0.0.1", r.port, old)
        c_new = await Carrier.connect("127.0.0.1", r.port, new)
        r.write_keys({"new": new})
        r.hup()
        sid, payload = await c_old.recv_type(FT["GOAWAY"], timeout=10)
        assert "revoked" in json.loads(payload)["reason"]
        assert await c_old.closed()
        with pytest.raises(HandshakeRejected):
            await Carrier.connect("127.0.0.1", r.port, old)
        c_new.send(enc(FT["PING"], 0, b"still-here"))
        assert await c_new.recv_type(FT["PONG"]) == (0, b"still-here")
        c_new.close()
    run(go())


def test_expired_key_is_refused(relay_factory, tmp_path):
    k = os.urandom(32)
    r = relay_factory(keys={"live": os.urandom(32)})
    r.write_keys({"live": r.keys["live"], "stale": k}, expires={"stale": "2001-01-01"})
    r.hup()
    time.sleep(0.5)

    async def go():
        with pytest.raises(HandshakeRejected):
            await Carrier.connect("127.0.0.1", r.port, k)
        c = await Carrier.connect("127.0.0.1", r.port, r.keys["live"])
        c.close()
    run(go())


def test_bad_keyring_reload_keeps_old_keys(relay):
    with open(relay.keyring, "w") as f:
        f.write("broken-line-without-key\n")
    relay.hup()
    time.sleep(0.5)

    async def go():
        c = await Carrier.connect("127.0.0.1", relay.port, relay.psk)
        c.close()
    run(go())


# ---------- stream mode ----------

def test_zero_rtt_open_with_first_bytes_in_same_burst(relay, echo_server):
    async def go():
        c = await Carrier.connect("127.0.0.1", relay.port, relay.psk)
        hello = b"\x16\x03\x01fake-client-hello" * 20
        # OPEN, DATA and FIN leave in one write, before the relay has even dialled the target.
        c.send(enc(FT["OPEN"], 1, open_payload("127.0.0.1", echo_server)),
               enc(FT["DATA"], 1, hello),
               enc(FT["DATA_ZLIB"], 1, zlib.compress(b"z" * 5000)),
               enc(FT["FIN"], 1))
        data, end, _ = await c.read_stream(1)
        assert data == hello + b"z" * 5000
        assert end == FT["FIN"]
        c.close()
    run(go())


def test_many_parallel_streams_on_one_carrier(relay, echo_server):
    async def go():
        c = await Carrier.connect("127.0.0.1", relay.port, relay.psk)
        n = 40
        for sid in range(1, n + 1):
            c.send(enc(FT["OPEN"], sid, open_payload("127.0.0.1", echo_server)),
                   enc(FT["DATA"], sid, f"stream-{sid}".encode()), enc(FT["FIN"], sid))
        got, done = {}, set()
        while len(done) < n:
            t, sid, p = await c.recv()
            if t == FT["DATA"]:
                got[sid] = got.get(sid, b"") + p
            elif t == FT["FIN"]:
                done.add(sid)
        assert all(got[s] == f"stream-{s}".encode() for s in range(1, n + 1))
        c.close()
    run(go())


def test_open_denied_by_egress_policy(relay_factory):
    r = relay_factory()   # default policy: no private / loopback destinations

    async def go():
        c = await Carrier.connect("127.0.0.1", r.port, r.psk)
        for sid, host in enumerate(["127.0.0.1", "169.254.169.254", "10.0.0.1", "localhost"], 1):
            c.send(enc(FT["OPEN"], sid, open_payload(host, 80)))
            data, end, payload = await c.read_stream(sid)
            assert (end, payload) == (FT["RST"], bytes([2])), host
        c.close()
    run(go())
    assert r.metrics()["streams_denied_policy"] == 4


def test_open_denied_port(relay):
    async def go():
        c = await Carrier.connect("127.0.0.1", relay.port, relay.psk)
        c.send(enc(FT["OPEN"], 1, open_payload("127.0.0.1", 25)))
        _, end, payload = await c.read_stream(1)
        assert (end, payload) == (FT["RST"], bytes([2]))
        c.close()
    run(go())


def test_open_connect_failure(relay):
    async def go():
        c = await Carrier.connect("127.0.0.1", relay.port, relay.psk)
        c.send(enc(FT["OPEN"], 1, open_payload("127.0.0.1", 1)))
        _, end, payload = await c.read_stream(1)
        assert (end, payload) == (FT["RST"], bytes([1]))
        c.close()
    run(go())


def test_pending_buffer_cap(relay_factory, hanging_port):
    r = relay_factory("--allow-cidr", "127.0.0.0/8", "--max-pending", "65536", "--connect-timeout", "20")

    async def go():
        c = await Carrier.connect("127.0.0.1", r.port, r.psk)
        c.send(enc(FT["OPEN"], 1, open_payload("127.0.0.1", hanging_port)))   # connect hangs
        for _ in range(6):
            c.send(enc(FT["DATA"], 1, os.urandom(16000)))
        _, end, payload = await c.read_stream(1)
        assert (end, payload) == (FT["RST"], bytes([3]))
        c.close()
    run(go())


def test_stream_limit(relay_factory, hanging_port):
    r = relay_factory("--allow-cidr", "127.0.0.0/8", "--max-streams", "2", "--connect-timeout", "20")

    async def go():
        c = await Carrier.connect("127.0.0.1", r.port, r.psk)
        for sid in (1, 2, 3):
            c.send(enc(FT["OPEN"], sid, open_payload("127.0.0.1", hanging_port)))
        _, end, payload = await c.read_stream(3)
        assert (end, payload) == (FT["RST"], bytes([3]))
        c.close()
    run(go())


def test_open_rate_limit(relay_factory, echo_server):
    r = relay_factory("--allow-cidr", "127.0.0.0/8", "--open-rate", "1", "--open-burst", "3")

    async def go():
        c = await Carrier.connect("127.0.0.1", r.port, r.psk)
        for sid in range(1, 6):
            c.send(enc(FT["OPEN"], sid, open_payload("127.0.0.1", echo_server)), enc(FT["FIN"], sid))
        ends = {}
        while len(ends) < 5:
            t, sid, p = await c.recv()
            if t in (FT["FIN"], FT["RST"]):
                ends[sid] = (t, p)
        assert sorted(ends.values()).count((FT["RST"], bytes([3]))) == 2
        c.close()
    run(go())


def test_duplicate_stream_id_closes_carrier(relay, echo_server):
    async def go():
        c = await Carrier.connect("127.0.0.1", relay.port, relay.psk)
        c.send(enc(FT["OPEN"], 7, open_payload("127.0.0.1", echo_server)),
               enc(FT["OPEN"], 7, open_payload("127.0.0.1", echo_server)))
        assert await c.closed()
    run(go())
    assert relay.metrics()["protocol_errors"] >= 1


def test_zlib_bomb_closes_carrier(relay, echo_server):
    async def go():
        c = await Carrier.connect("127.0.0.1", relay.port, relay.psk)
        bomb = zlib.compress(b"\x00" * (8 << 20), 9)
        assert len(bomb) < 65535
        c.send(enc(FT["OPEN"], 1, open_payload("127.0.0.1", echo_server)), enc(FT["DATA_ZLIB"], 1, bomb))
        assert await c.closed()
    run(go())


def test_unknown_frame_type_closes_carrier(relay):
    async def go():
        c = await Carrier.connect("127.0.0.1", relay.port, relay.psk)
        c.send(enc(200, 0, b""))
        assert await c.closed()
    run(go())


def test_ping_pong_echoes_payload(relay):
    async def go():
        c = await Carrier.connect("127.0.0.1", relay.port, relay.psk)
        ts = struct.pack("!d", time.time())
        c.send(enc(FT["PING"], 0, ts))
        assert await c.recv_type(FT["PONG"]) == (0, ts)
        c.close()
    run(go())


def test_idle_carrier_is_closed(relay_factory):
    r = relay_factory("--idle-timeout", "1")

    async def go():
        c = await Carrier.connect("127.0.0.1", r.port, r.psk)
        assert await c.closed(timeout=5)
    run(go())
    assert r.metrics()["carriers_idle_closed"] >= 1


def test_shutdown_sends_goaway(relay):
    async def go():
        c = await Carrier.connect("127.0.0.1", relay.port, relay.psk)
        relay.proc.terminate()
        sid, payload = await c.recv_type(FT["GOAWAY"], timeout=5)
        assert "shutting down" in json.loads(payload)["reason"]
    run(go())


# ---------- ground fetch ----------

def fetch_request(method, url, *headers):
    return zlib.compress("\n".join([method, url, *headers]).encode())


@pytest.mark.parametrize("path,expect", [
    ("/hello", b"hello from the ground\n"),
    ("/chunked", b"one,two,three"),
    ("/redirect", b"hello from the ground\n"),
])
def test_fetch(relay, http_server, path, expect):
    async def go():
        c = await Carrier.connect("127.0.0.1", relay.port, relay.psk)
        c.send(enc(FT["FETCH"], 1, fetch_request("GET", f"http://127.0.0.1:{http_server}{path}")))
        data, end, _ = await c.read_stream(1)
        head, body = data.split(b"\r\n\r\n", 1)
        assert head.startswith(b"HTTP/1.") and b" 200 " in head.split(b"\r\n")[0]
        assert body == expect and end == FT["FIN"]
        c.close()
    run(go())


def test_fetch_forwards_extra_headers_and_compresses(relay, http_server):
    async def go():
        c = await Carrier.connect("127.0.0.1", relay.port, relay.psk)
        c.send(enc(FT["FETCH"], 1, fetch_request("GET", f"http://127.0.0.1:{http_server}/echo-header", "X-Test: abc")),
               enc(FT["FETCH"], 3, fetch_request("GET", f"http://127.0.0.1:{http_server}/big")))
        bodies, wire, ended = {1: bytearray(), 3: bytearray()}, 0, set()
        while ended != {1, 3}:
            t, sid, p = await c.recv()
            if t == FT["DATA_ZLIB"]:
                wire += len(p) if sid == 3 else 0
                bodies[sid] += zlib.decompress(p)
            elif t == FT["DATA"]:
                wire += len(p) if sid == 3 else 0
                bodies[sid] += p
            elif t in (FT["FIN"], FT["RST"]):
                ended.add(sid)
        assert bytes(bodies[1]).endswith(b"\r\n\r\nabc\n")
        body = bodies[3]
        assert body.split(b"\r\n\r\n", 1)[1] == ("satmux compresses plaintext well. " * 3000).encode()
        assert wire < len(body) / 10
        c.close()
    run(go())


def test_fetch_denied_by_policy(relay_factory):
    r = relay_factory()

    async def go():
        c = await Carrier.connect("127.0.0.1", r.port, r.psk)
        c.send(enc(FT["FETCH"], 1, fetch_request("GET", "http://169.254.169.254/latest/meta-data/")))
        data, _, _ = await c.read_stream(1)
        assert data.startswith(b"HTTP/1.1 403")
        c.close()
    run(go())


# ---------- packet mode ----------

def tun_open(c, **req):
    c.send(enc(FT["TUN_OPEN"], 0, json.dumps(req).encode()))


def test_tun_config_and_icmp_round_trip(relay):
    async def go():
        c = await Carrier.connect("127.0.0.1", relay.port, relay.psk, flags=1)
        tun_open(c, client="test")
        _, cfg = await c.recv_type(FT["TUN_CONFIG"])
        cfg = json.loads(cfg)
        assert cfg["prefix"] == 24 and cfg["gateway"] == "10.77.0.1" and cfg["mtu"] == 1380
        assert cfg["dns"] == ["1.1.1.1", "9.9.9.9"]
        assert cfg["exit"] == "127.0.0.1", "the client's own address, so it sees when its exit moves"
        me = bytes(int(x) for x in cfg["ipv4"].split("."))
        ping = icmp_echo(me, bytes([8, 8, 8, 8]))
        c.send(enc(FT["IP"], 0, ping))
        _, reply = await c.recv_type(FT["IP"])
        assert reply[12:16] == bytes([8, 8, 8, 8]) and reply[16:20] == me
        assert reply[20] == 0  # echo reply
        assert reply[28:] == ping[28:]
        c.close()
    run(go())


def test_tun_same_session_shares_address_and_spreads_flows(relay):
    async def go():
        sess = os.urandom(16)
        cs = [await Carrier.connect("127.0.0.1", relay.port, relay.psk, sess_id=sess, flags=1) for _ in range(3)]
        ips = set()
        for c in cs:
            tun_open(c)
            ips.add(json.loads((await c.recv_type(FT["TUN_CONFIG"]))[1])["ipv4"])
        assert len(ips) == 1
        me = bytes(int(x) for x in ips.pop().split("."))
        for port in range(40000, 40030):
            cs[0].send(enc(FT["IP"], 0, udp_packet(me, bytes([1, 1, 1, 1]), port, 53, b"q")))
        seen = {}

        async def drain(i, c):
            try:
                while True:
                    _, p = await c.recv_type(FT["IP"], timeout=1.0)
                    seen[i] = seen.get(i, 0) + 1
            except asyncio.TimeoutError:
                pass
        await asyncio.gather(*(drain(i, c) for i, c in enumerate(cs)))
        assert sum(seen.values()) == 30
        assert len(seen) >= 2   # replies are spread over the session's carriers
        for c in cs:
            c.close()
    run(go())


def test_tun_other_session_gets_other_address(relay):
    async def go():
        a = await Carrier.connect("127.0.0.1", relay.port, relay.psk)
        b = await Carrier.connect("127.0.0.1", relay.port, relay.psk)
        tun_open(a)
        tun_open(b)
        ia = json.loads((await a.recv_type(FT["TUN_CONFIG"]))[1])["ipv4"]
        ib = json.loads((await b.recv_type(FT["TUN_CONFIG"]))[1])["ipv4"]
        assert ia != ib
        a.close()
        b.close()
    run(go())


def test_tun_spoofed_source_and_private_destination_dropped(relay):
    async def go():
        c = await Carrier.connect("127.0.0.1", relay.port, relay.psk)
        tun_open(c)
        me = bytes(int(x) for x in json.loads((await c.recv_type(FT["TUN_CONFIG"]))[1])["ipv4"].split("."))
        c.send(enc(FT["IP"], 0, icmp_echo(bytes([10, 77, 0, 200]), bytes([8, 8, 8, 8]))),
               enc(FT["IP"], 0, icmp_echo(me, bytes([192, 168, 1, 1]))),
               enc(FT["IP"], 0, icmp_echo(me, bytes([10, 77, 0, 9]))),
               enc(FT["IP"], 0, b"\x45garbage"),
               enc(FT["IP"], 0, icmp_echo(me, bytes([10, 77, 0, 1]))))   # the gateway is reachable
        _, reply = await c.recv_type(FT["IP"])
        assert reply[12:16] == bytes([10, 77, 0, 1])
        with pytest.raises(asyncio.TimeoutError):
            await c.recv_type(FT["IP"], timeout=0.5)
        c.close()
    run(go())
    m = relay.metrics()
    assert m["tun_drops_spoofed"] == 1 and m["tun_drops_policy"] == 2 and m["tun_drops_malformed"] == 1


def test_tun_gateway_offers_only_ping(relay):
    """Without a stats page on the tunnel (loopback backend), TCP to the gateway is dropped: SSH etc."""
    async def go():
        c = await Carrier.connect("127.0.0.1", relay.port, relay.psk)
        tun_open(c)
        me = bytes(int(x) for x in json.loads((await c.recv_type(FT["TUN_CONFIG"]))[1])["ipv4"].split("."))
        gw = bytes([10, 77, 0, 1])
        c.send(enc(FT["IP"], 0, tcp_syn(me, gw, 40000, 22)), enc(FT["IP"], 0, tcp_syn(me, gw, 40001, relay.health)))
        await asyncio.sleep(0.3)
        c.close()
    run(go())
    assert relay.metrics()["tun_drops_gateway"] == 2


def test_tun_packets_without_session_dropped(relay):
    async def go():
        c = await Carrier.connect("127.0.0.1", relay.port, relay.psk)
        c.send(enc(FT["IP"], 0, icmp_echo(bytes([10, 77, 0, 2]), bytes([8, 8, 8, 8]))))
        with pytest.raises(asyncio.TimeoutError):
            await c.recv_type(FT["IP"], timeout=0.5)
        c.close()
    run(go())
    assert relay.metrics()["tun_drops_no_session"] >= 1


def test_tun_session_survives_carrier_reconnect(relay):
    async def go():
        sess = os.urandom(16)
        a = await Carrier.connect("127.0.0.1", relay.port, relay.psk, sess_id=sess)
        tun_open(a)
        ip1 = json.loads((await a.recv_type(FT["TUN_CONFIG"]))[1])["ipv4"]
        a.close()
        await asyncio.sleep(0.3)
        b = await Carrier.connect("127.0.0.1", relay.port, relay.psk, sess_id=sess)
        tun_open(b)
        ip2 = json.loads((await b.recv_type(FT["TUN_CONFIG"]))[1])["ipv4"]
        assert ip1 == ip2
        b.close()
    run(go())


def test_tun_disabled(relay_factory):
    r = relay_factory()

    async def go():
        c = await Carrier.connect("127.0.0.1", r.port, r.psk)
        assert "tun" not in c.info["features"]
        tun_open(c)
        assert "error" in json.loads((await c.recv_type(FT["TUN_CONFIG"]))[1])
        c.close()
    run(go())


def test_tun_pool_exhaustion(relay_factory):
    r = relay_factory("--tun", "--tun-backend", "loopback", "--tun-net", "192.0.2.0/30")

    async def go():
        a = await Carrier.connect("127.0.0.1", r.port, r.psk)
        b = await Carrier.connect("127.0.0.1", r.port, r.psk)
        tun_open(a)
        assert json.loads((await a.recv_type(FT["TUN_CONFIG"]))[1])["ipv4"] == "192.0.2.2"
        tun_open(b)
        assert "exhausted" in json.loads((await b.recv_type(FT["TUN_CONFIG"]))[1])["error"]
    run(go())
