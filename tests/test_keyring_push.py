"""Signed keyring pushes to a relay (satmuxctl as the key authority): only from an admin network,
only with the right signature, relay name, freshness and a newer serial; else the decoy 404."""
import asyncio
import json
import os
import socket
import ssl
import subprocess
import time

import pytest

import satmux
from wire import Carrier


def keypair(d):
    priv, pub = os.path.join(d, "admin.key"), os.path.join(d, "admin.pub")
    subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", priv], check=True, capture_output=True)
    subprocess.run(["openssl", "pkey", "-in", priv, "-pubout", "-out", pub], check=True, capture_output=True)
    return priv, pub


def sign(priv, doc, d):
    m = os.path.join(d, "msg")
    with open(m, "wb") as f:
        f.write(satmux.keyring_push_message(doc))
    sig = subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", priv, "-rawin", "-in", m],
                         check=True, capture_output=True).stdout
    return dict(doc, sig=sig.hex())


def post(port, body: bytes, path="/.well-known/satmux/keyring", accept="", full=False):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    ctx.set_alpn_protocols(["http/1.1"])
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw, ctx.wrap_socket(raw) as s:
        extra = f"Accept: {accept}\r\n" if accept else ""
        s.sendall(f"POST {path} HTTP/1.1\r\nHost: x\r\n{extra}Content-Length: {len(body)}\r\n\r\n".encode() + body)
        out = b""
        while True:
            d = s.recv(4096)
            if not d:
                break
            out += d
    return out if full else out.split(b"\r\n", 1)[0].decode()


@pytest.fixture
def admin(relay_factory, tmp_path):
    priv, pub = keypair(str(tmp_path))
    old = os.urandom(32)

    def make(admin_from="127.0.0.0/8"):
        return relay_factory("--allow-cidr", "127.0.0.0/8", "--admin-pubkey", pub, "--admin-from", admin_from,
                             "--relay-name", "home.example", keys={"phone": old})
    return make, priv, old, str(tmp_path)


def connects(relay, psk):
    async def go():
        c = await Carrier.connect("127.0.0.1", relay.port, psk, relay.pin, proto=5)
        c.close()
    try:
        asyncio.run(go())
        return True
    except Exception:
        return False


def test_a_signed_push_replaces_the_keyring(admin):
    make, priv, old, d = admin
    relay = make()
    new = os.urandom(32)
    doc = sign(priv, {"relay": "home.example", "serial": 1, "issued": int(time.time()),
                      "keyring": f"laptop {new.hex()}\n"}, d)
    assert post(relay.port, json.dumps(doc).encode()) == "HTTP/1.1 204 No Content"
    deadline = time.time() + 5
    while time.time() < deadline and not connects(relay, new):
        time.sleep(0.1)
    assert connects(relay, new) and not connects(relay, old)
    assert open(relay.keyring).read() == f"laptop {new.hex()}\n"
    assert oct(os.stat(relay.keyring).st_mode & 0o777) == "0o600"
    m = relay.metrics()
    assert m["keyring_pushes"] == 1
    # the same push again (replay) is refused; a newer one is accepted
    assert post(relay.port, json.dumps(doc).encode()).startswith("HTTP/1.1 404")
    doc2 = sign(priv, dict(doc, serial=2, keyring=f"laptop {new.hex()}\nphone {old.hex()}\n"), d)
    assert post(relay.port, json.dumps(doc2).encode()) == "HTTP/1.1 204 No Content"
    assert relay.metrics()["keyring_pushes"] == 2


def test_bad_pushes_get_the_decoy_and_change_nothing(admin, tmp_path):
    make, priv, old, d = admin
    relay = make()
    other_priv, _ = keypair(str(tmp_path / ".."))
    now = int(time.time())
    base = {"relay": "home.example", "serial": 5, "issued": now, "keyring": f"evil {'ab' * 32}\n"}
    bad = [
        sign(other_priv, base, d),                                     # signed by someone else
        sign(priv, dict(base, relay="nl.home.example"), d),            # meant for another relay
        sign(priv, dict(base, issued=now - 3600), d),                  # stale
        dict(sign(priv, base, d), keyring=f"evil2 {'cd' * 32}\n"),     # changed after signing
        sign(priv, dict(base, keyring="not a keyring"), d),            # signed garbage
    ]
    before = open(relay.keyring).read()
    for doc in bad:
        assert post(relay.port, json.dumps(doc).encode()).startswith("HTTP/1.1 404"), doc
    assert post(relay.port, b"{not json").startswith("HTTP/1.1 404")
    assert open(relay.keyring).read() == before and connects(relay, old)
    assert relay.metrics()["keyring_pushes_refused"] == 6


def test_pushes_from_outside_the_admin_network_are_never_considered(admin):
    make, priv, old, d = admin
    relay = make(admin_from="192.0.2.0/24")
    doc = sign(priv, {"relay": "home.example", "serial": 1, "issued": int(time.time()),
                      "keyring": f"evil {'ab' * 32}\n"}, d)
    assert post(relay.port, json.dumps(doc).encode()).startswith("HTTP/1.1 404")
    assert "evil" not in open(relay.keyring).read()
    assert relay.metrics().get("keyring_pushes_refused", 0) == 0        # not even looked at


def test_admin_flags_must_come_together(relay_factory, tmp_path):
    priv, pub = keypair(str(tmp_path))
    r = subprocess.run([satmux.sys.executable, satmux.__file__, "server", "--admin-pubkey", pub, "--psk-hex", "ab" * 32,
                        "--state-dir", str(tmp_path / "st"), "--port", "0", "--health-port", "0"],
                       capture_output=True, text=True, timeout=20)
    assert r.returncode != 0 and "--admin-from" in (r.stderr + r.stdout)


def test_satmuxctl_asking_for_json_gets_where_clients_exit(admin):
    make, priv, old, d = admin
    relay = make()
    assert connects(relay, old)   # one client, so there is an exit point (no location: lookups are off in tests)
    doc = sign(priv, {"relay": "home.example", "serial": 5, "issued": int(time.time()),
                      "keyring": f"phone {old.hex()}\n"}, d)
    out = post(relay.port, json.dumps(doc).encode(), accept="application/json", full=True)
    head, _, body = out.partition(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 200 OK") and b"application/json" in head
    report = json.loads(body)
    assert set(report) - {"vpns"} == {"relay", "exits", "health", "wants", "devices", "pairing"} and report["wants"] == []
    h = report["health"]
    assert h["version"] == satmux.__version__ and h["counters"]["handshakes_ok"] >= 1 and "tun" not in h
    assert report["exits"] and set(report["exits"][0]) == {"last_seen", "carriers", "ground_ms", "net", "city",
                                                          "country", "org", "loc"}
    assert report["exits"][0]["net"] == "127.0.0.0/24", "the exit's network, for Starlink's list"
    assert b"127.0.0.1" not in body, "no addresses in the report"
    bad = sign(priv, {"relay": "home.example", "serial": 5, "issued": int(time.time()), "keyring": "x"}, d)
    assert post(relay.port, json.dumps(bad).encode(), accept="application/json").endswith("404 Not Found")


def sign_regions(priv, doc, d):
    m = os.path.join(d, "rmsg")
    with open(m, "wb") as f:
        f.write(satmux.regions_push_message(doc))
    sig = subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", priv, "-rawin", "-in", m],
                         check=True, capture_output=True).stdout
    return dict(doc, regions_sig=sig.hex())


def regions_json(relay):
    import urllib.request
    return json.loads(urllib.request.urlopen(f"http://127.0.0.1:{relay.health}/regions.json", timeout=3).read())


REGIONS_DOC = {"regions": [{"key": "jp", "city": "Tokyo", "host": "jp.example", "port": 8444, "pin": "ab", "state": "off"}],
               "catalog": [{"key": "jp", "city": "Tokyo"}, {"key": "nl", "city": "Amsterdam"}],
               "starters": ["phone"], "idle_minutes": 15, "devices": {"phone": ["jp"], "tablet": []},
               "recommended": ["jp"], "max": 10, "defaults": {"phone": "jp"}}


def test_a_signed_regions_document_rides_along_with_the_keyring(admin):
    """satmuxctl's regions document (signed on its own) is kept and shown to devices."""
    make, priv, old, d = admin
    relay = make()
    assert regions_json(relay)["available"] is False
    doc = sign(priv, {"relay": "home.example", "serial": 10, "issued": int(time.time()),
                      "keyring": f"phone {old.hex()}\n"}, d)
    doc = sign_regions(priv, dict(doc, regions=REGIONS_DOC), d)
    assert post(relay.port, json.dumps(doc).encode()) == "HTTP/1.1 204 No Content"
    got = regions_json(relay)
    assert got["available"] and got["regions"][0]["city"] == "Tokyo" and len(got["catalog"]) == 2
    assert got["can_start"] is False, "not from a tunnel address: no device, no starting"
    assert "starters" not in got


def test_a_regions_document_with_a_bad_signature_is_ignored(admin):
    make, priv, old, d = admin
    relay = make()
    doc = sign(priv, {"relay": "home.example", "serial": 12, "issued": int(time.time()),
                      "keyring": f"phone {old.hex()}\n"}, d)
    doc = dict(doc, regions=REGIONS_DOC, regions_sig="00" * 64)
    assert post(relay.port, json.dumps(doc).encode()) == "HTTP/1.1 204 No Content"   # the keyring still applies
    assert regions_json(relay)["available"] is False


def test_device_wishes_are_checked_and_queued_for_satmuxctl():
    import types
    srv = types.SimpleNamespace(regions_doc=REGIONS_DOC, region_wants=[])
    srv.regions_for = lambda device: satmux.Server.regions_for(srv, device)
    wish = lambda device, path, body: satmux.Server.region_wish(srv, device, path, body)[0]  # noqa: E731
    assert wish(None, "/regions/start", b'{"region":"jp"}').startswith("403")
    assert wish("laptop", "/regions/start", b'{"region":"jp"}').startswith("403")
    assert wish("phone", "/regions/start", b'{"region":"nl"}').startswith("400"), "not offered yet"
    assert wish("phone", "/regions/start", b"not json").startswith("400")
    assert wish("phone", "/regions/start", b'{"region":"jp"}').startswith("202")
    assert wish("phone", "/regions/stop", b'{"region":"jp"}').startswith("202")
    assert wish("phone", "/regions/choose", b'{"regions":["jp","nl"]}').startswith("202")
    assert wish("phone", "/regions/choose", b'{"regions":["zz"]}').startswith("400")
    assert [(w["device"], w["action"]) for w in srv.region_wants] == [("phone", "start"), ("phone", "stop"), ("phone", "choose")]
    assert satmux.Server.regions_for(srv, "phone")["can_start"] is True
    assert satmux.Server.regions_for(srv, "tablet")["regions"] == [], "each device sees its own list"
    assert satmux.Server.regions_for(srv, "phone")["recommended"] == ["jp"]
    assert satmux.Server.regions_for(srv, "phone")["default"] == "jp"
    assert satmux.Server.regions_for(srv, "tablet")["default"] == "auto"
