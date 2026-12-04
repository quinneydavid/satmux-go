"""Carrier v5: the client speaks first; without a valid key the relay is a plain web server's 404."""
import asyncio
import json
import os
import subprocess
import time

import pytest

from wire import DECOY_PREFIX, FT, Carrier, HandshakeRejected, enc, open_payload, tls_open


def run(coro):
    return asyncio.run(coro)


def test_v5_stream_and_packet_mode(relay, echo_server):
    async def go():
        c = await Carrier.connect("127.0.0.1", relay.port, relay.psk, proto=5)
        assert c.info["server"].startswith("satmux/") and "tun" in c.info["features"]
        c.send(enc(FT["OPEN"], 1, open_payload("127.0.0.1", echo_server)), enc(FT["DATA"], 1, b"hello v5"),
               enc(FT["FIN"], 1))
        data, end, _ = await c.read_stream(1)
        assert data == b"hello v5" and end == FT["FIN"]
        c.close()
        p = await Carrier.connect("127.0.0.1", relay.port, relay.psk, proto=5, flags=1)
        p.send(enc(FT["TUN_OPEN"], 0, b"{}"))
        cfg = json.loads((await p.recv_type(FT["TUN_CONFIG"]))[1])
        assert cfg["ipv4"].startswith("10.77.0.")
        p.close()
    run(go())
    m = relay.metrics()
    assert m["handshakes_v5"] == 2 and m.get("decoy_responses", 0) == 0


@pytest.mark.parametrize("alpn", [None, ["h2", "http/1.1"], ["http/1.1"]])
def test_scanners_see_a_web_server(relay, alpn):
    """A browser or scanner request gets nginx's 404, never anything satmux-specific."""
    async def go():
        r, w = await tls_open("127.0.0.1", relay.port, alpn)
        assert w.get_extra_info("ssl_object").selected_alpn_protocol() in (None, "http/1.1")
        w.write(b"GET / HTTP/1.1\r\nHost: relay.example\r\nUser-Agent: scanner\r\n\r\n")
        await w.drain()
        body = await asyncio.wait_for(r.read(), 5)
        assert body.startswith(DECOY_PREFIX) and b"nginx" in body and b"satmux" not in body.lower()
        assert b"SMX" not in body
    run(go())
    assert relay.metrics()["decoy_responses"] == 1


def test_silent_client_gets_nothing(relay_factory):
    r = relay_factory("--handshake-timeout", "1")

    async def go():
        rd, w = await tls_open("127.0.0.1", r.port)
        assert await asyncio.wait_for(rd.read(), 5) == b""     # no greeting, no magic: just closed
    run(go())


def test_wrong_key_gets_the_404_and_counts(relay):
    async def go():
        with pytest.raises(HandshakeRejected, match="decoy"):
            await Carrier.connect("127.0.0.1", relay.port, os.urandom(32), proto=5)
    run(go())
    m = relay.metrics()
    assert m["handshakes_failed"] == 1 and m["decoy_responses"] == 1


def test_clock_skew_is_refused_but_never_banned(relay_factory):
    r = relay_factory("--max-auth-failures", "2", "--clock-skew", "60")

    async def go():
        for _ in range(3):
            with pytest.raises(HandshakeRejected, match="decoy"):
                await Carrier.connect("127.0.0.1", r.port, r.psk, proto=5, ts=int(time.time()) - 600)
        c = await Carrier.connect("127.0.0.1", r.port, r.psk, proto=5)    # clock fixed: in at once
        c.close()
    run(go())
    m = r.metrics()
    assert m["handshakes_clock_skew"] == 3 and m.get("bans", 0) == 0


def test_replayed_hello_is_refused(relay):
    async def go():
        ts, cnonce, sess = int(time.time()), os.urandom(16), os.urandom(16)
        c = await Carrier.connect("127.0.0.1", relay.port, relay.psk, proto=5, ts=ts, cnonce=cnonce, sess_id=sess)
        c.close()
        with pytest.raises(HandshakeRejected, match="decoy"):
            await Carrier.connect("127.0.0.1", relay.port, relay.psk, proto=5, ts=ts, cnonce=cnonce, sess_id=sess)
    run(go())
    assert relay.metrics()["handshakes_replayed"] == 1


def test_hello_bound_to_the_relay_certificate(relay):
    """A hello made for another relay's certificate (e.g. replayed through an interceptor) fails."""
    async def go():
        with pytest.raises(HandshakeRejected):
            await Carrier.connect("127.0.0.1", relay.port, relay.psk, proto=5, mac_cert_hash=b"\x00" * 32)
    run(go())


def test_no_v4_hides_the_old_protocol(relay_factory):
    r = relay_factory("--no-v4", "--handshake-timeout", "1")

    async def go():
        rd, w = await tls_open("127.0.0.1", r.port, ["satmux/4"])
        assert w.get_extra_info("ssl_object").selected_alpn_protocol() is None
        assert await asyncio.wait_for(rd.read(), 5) == b""      # no SMX4 greeting any more
        c = await Carrier.connect("127.0.0.1", r.port, r.psk, proto=5)
        c.close()
    run(go())


def test_v4_still_works_by_default(relay):
    async def go():
        c = await Carrier.connect("127.0.0.1", relay.port, relay.psk)
        c.close()
    run(go())
    assert relay.metrics()["handshakes_v4"] == 1


def test_new_certificates_have_a_generic_name(tmp_path):
    import satmux
    cert, _ = satmux.ensure_cert(str(tmp_path))
    subject = subprocess.run(["openssl", "x509", "-noout", "-subject", "-in", cert], capture_output=True, text=True).stdout
    assert "localhost" in subject and "satmux" not in subject.lower()
