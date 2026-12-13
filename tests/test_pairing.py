"""Pairing a new server through the home relay, and per-device connection status in relay reports."""
import asyncio
import json
import os
import subprocess
import sys
import time

import pytest

import satmux
import satmuxctl as ctl
from conftest import ROOT
from test_keyring_push import post
from wire import Carrier


@pytest.fixture
def home(relay_factory, tmp_path):
    """satmuxctl's authority and a real home relay that never bans (these tests send many bad requests)."""
    auth = ctl.Authority(str(tmp_path / "data"), "home.example", regions=["nl"])
    pub = tmp_path / "admin.pub"
    pub.write_text(auth.public_key_pem())
    relay = relay_factory("--allow-cidr", "127.0.0.0/8", "--admin-pubkey", str(pub), "--admin-from", "127.0.0.0/8",
                          "--relay-name", "home.example", "--max-auth-failures", "0", keys={"bootstrap": os.urandom(32)})
    auth.home_addr = f"127.0.0.1:{relay.port}"
    auth.add_device(label="Phone")
    return auth, relay, str(pub)


@pytest.fixture
def own_cert(tmp_path):
    """A second relay certificate, so the new server's pin differs from the home relay's."""
    cert, key = satmux.ensure_cert(str(tmp_path / "new-relay"))
    return cert, key, satmux.cert_pin_from_pem(cert).hex()


def pair_body(code, pin="ab" * 32, **kw):
    return json.dumps(dict({"code": code, "pin": pin, "name": "", "addr": "", "port": 8444}, **kw)).encode()


def test_pairing_end_to_end(home, relay_factory, own_cert):
    auth, relay, pub = home
    auth.push_home()
    p = auth.new_pairing("Cabin")
    code, name = p["code"], "cabin.home.example"
    assert p["name"] == name and len(code) == 4 and set(code) <= set(ctl.PAIR_ALPHABET)
    key_b64 = "".join(auth.public_key_pem().strip().splitlines()[1:-1])
    assert f"--pair {code}@home.example --relay-name {name} --admin-key {key_b64}" in p["command"]
    assert p["command"].endswith(f"--pair-pin {relay.pin.hex()}"), "the home relay's pin, once known"
    assert ctl.Console(auth, None).state()["pairing"] == []

    cert, key, new_pin = own_cert
    new = relay_factory("--allow-cidr", "127.0.0.0/8", "--admin-pubkey", pub, "--admin-from", "127.0.0.0/8",
                        "--relay-name", name, "--cert", cert, "--key", key, keys={"bootstrap": os.urandom(32)})
    spec = f"{code}@127.0.0.1:{relay.port}"
    # the home relay does not know the code until satmuxctl's next push: dropped
    assert satmux.pair_request(spec, new_pin, name, "127.0.0.1", new.port, relay.pin.hex()) is False
    auth.push_home()
    with pytest.raises(ConnectionError, match="another certificate"):
        satmux.pair_request(spec, new_pin, name, "127.0.0.1", new.port, "00" * 32)
    # the new server's side, as deploy/ground-relay.sh runs it (works next to either relay)
    r = subprocess.run([sys.executable, os.path.join(ROOT, "satmux.py"), "pair", spec.lower(), "--cert", cert,
                        "--relay-name", name, "--addr", "127.0.0.1", "--port", str(new.port),
                        "--home-pin", relay.pin.hex(), "--wait", "5"], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stdout + r.stderr

    auth.push_home()
    report = auth.last_report["pairing"]
    assert len(report) == 1 and report[0]["code"] == code and report[0]["pin"] == new_pin
    assert report[0]["seen"] == "127.0.0.1"
    pending = ctl.Console(auth, None).state()["pairing"]
    assert [(x["label"], x["name"], x["addr"]) for x in pending] == [("Cabin", name, f"127.0.0.1:{new.port}")]

    entry = auth.approve_pairing(pending[0]["id"])
    assert entry["pair_pin"] == new_pin and entry["pin"] is None
    assert "srv=" not in auth.profile("phone"), "listed in profiles only once a push reached it"
    assert auth.push_server(entry) == f"pushed 1 device key(s) to {name}"
    assert auth.extra_servers()[0]["pin"] == new_pin
    dev_key = bytes.fromhex(auth.devices()["phone"]["key"])
    assert open(new.keyring).read() == f"phone {satmux.relay_key(dev_key, name).hex()}\n"
    assert ctl.parse_servers(auth.profile("phone"))[0]["pin"] == new_pin
    # single use
    assert auth.open_pairings() == {} and auth.pending_pairings() == []
    with pytest.raises(ctl.CloudError, match="Request expired."):
        auth.approve_pairing(pending[0]["id"])
    auth.push_home()
    assert auth.last_report["pairing"] == [], "the home relay forgets codes satmuxctl no longer has open"
    assert satmux.pair_request(spec, new_pin, name, "127.0.0.1", new.port) is False


def test_a_pin_that_does_not_match_is_refused_on_the_first_push(home, relay_factory, own_cert):
    auth, relay, pub = home
    cert, key, new_pin = own_cert
    new = relay_factory("--allow-cidr", "127.0.0.0/8", "--admin-pubkey", pub, "--admin-from", "127.0.0.0/8",
                        "--relay-name", "lake.home.example", "--cert", cert, "--key", key, keys={"b": os.urandom(32)})
    code = auth.new_pairing("Lake")["code"]
    auth.take_pairing([{"code": code, "name": "lake.home.example", "addr": "127.0.0.1", "port": new.port,
                        "pin": "cd" * 32, "seen": "127.0.0.1", "t": 1}])
    entry = auth.approve_pairing(auth.pending_pairings()[0]["id"])
    with pytest.raises(ctl.CloudError, match="another certificate"):
        auth.push_server(entry)
    assert auth.extra_servers()[0]["pin"] is None
    assert "phone" not in open(new.keyring).read(), "no keys for a server that is not the one approved"


@pytest.mark.skipif(bool(os.environ.get("SATMUX_RELAY")), reason="--pair is satmux.py's (the Rust relay pairs with `satmux.py pair`)")
def test_a_relay_started_with_pair_asks_the_home_relay(home, relay_factory, own_cert):
    auth, relay, pub = home
    code = auth.new_pairing("Boat")["code"]
    auth.push_home()
    cert, key, new_pin = own_cert
    new = relay_factory("--allow-cidr", "127.0.0.0/8", "--admin-pubkey", pub, "--admin-from", "127.0.0.0/8",
                        "--relay-name", "boat.home.example", "--cert", cert, "--key", key,
                        "--pair", f"{code}@127.0.0.1:{relay.port}", "--pair-pin", relay.pin.hex(),
                        keys={"b": os.urandom(32)})
    deadline = time.time() + 10
    while time.time() < deadline and not auth.pending_pairings():
        time.sleep(0.3)
        auth.push_home()
    (req,) = auth.pending_pairings()
    assert (req["name"], req["addr"], req["pin"]) == ("boat.home.example", f"127.0.0.1:{new.port}", new_pin)
    assert auth.decline_pairing(req["id"]) and auth.open_pairings() == {}, "declining uses up the code"


def test_unknown_expired_and_mismatched_requests_are_dropped(tmp_path):
    now = [1_000_000.0]
    auth = ctl.Authority(str(tmp_path / "d"), "vpn.example.com", clock=lambda: now[0])
    code = auth.new_pairing("Parents’ House")["code"]
    name = "parents-house.vpn.example.com"
    ok = {"code": code, "name": name, "addr": "", "port": 993, "pin": "ab" * 32, "seen": "203.0.113.7", "t": 5}
    auth.take_pairing([
        dict(ok, code="ZZZZ" if code != "ZZZZ" else "YYYY"),      # not issued here
        dict(ok, name="other.vpn.example.com"),                     # for another name
        dict(ok, pin="nope"),                                       # no pin
        dict(ok, seen="", addr=""),                                 # no address at all
        "junk",
        ok,
        dict(ok, addr="relay.example.net", port=8444),
    ])
    assert sorted(r["addr"] for r in auth.pending_pairings()) == ["203.0.113.7:993", "relay.example.net:8444"]
    auth.take_pairing([ok])
    assert len(auth.pending_pairings()) == 2, "the same request twice is one"
    with pytest.raises(ctl.CloudError, match="Enter a name."):
        auth.new_pairing(" ")
    with pytest.raises(ctl.CloudError, match="reserved"):
        auth.new_pairing("NL")
    now[0] += ctl.PAIR_TTL + 1
    assert auth.pending_pairings() == [] and auth.open_pairings() == {}
    with pytest.raises(ctl.CloudError, match="Request expired."):
        auth.approve_pairing(next(iter(auth.pair_requests), "x"))
    assert oct(os.stat(os.path.join(auth.dir, ctl.PAIR_FILE)).st_mode & 0o777) == "0o600"


def test_install_command_uses_this_release(tmp_path):
    auth = ctl.Authority(str(tmp_path / "d"), "vpn.example.com")
    key = "".join(auth.public_key_pem().strip().splitlines()[1:-1])
    auth.version = "0.8.9"
    cmd = auth.pair_command("K7XQ", "cabin.vpn.example.com")
    assert cmd == ("curl -fsSL https://github.com/quinneydavid/satmux-go/releases/download/v0.8.9/relay.sh"
                   f" | sudo sh -s -- --pair K7XQ@vpn.example.com --relay-name cabin.vpn.example.com --admin-key {key}")
    assert "git clone" not in cmd and "--pair-pin" not in cmd, "no pin until the home relay's is known"
    for version in ("dev", "0.9.0-rc1", ""):
        auth.version = version
        assert auth.pair_command("K7XQ", "cabin.vpn.example.com").startswith(
            "curl -fsSL https://github.com/quinneydavid/satmux-go/releases/latest/download/relay.sh | sudo sh -s -- ")
    assert ctl.Authority(str(tmp_path / "e"), "vpn.example.com").version == ctl.VERSION
    with open(os.path.join(ROOT, "VERSION")) as f:
        assert ctl.VERSION == f.read().strip()


def test_a_new_code_for_the_same_name_replaces_the_old_one(tmp_path):
    auth = ctl.Authority(str(tmp_path / "d"), "vpn.example.com")
    first = auth.new_pairing("Cabin")["code"]
    second = auth.new_pairing("Cabin")["code"]
    assert list(auth.open_pairings()) == [second] and (first == second or first not in auth.open_pairings())
    auth.add_server("Cabin", "203.0.113.7")
    with pytest.raises(ctl.CloudError, match="A server with that name exists."):
        auth.new_pairing("Cabin")


def test_pair_endpoint_limits(home):
    auth, relay, pub = home
    code = auth.new_pairing("Cabin")["code"]
    path = "/.well-known/satmux/pair"
    assert post(relay.port, pair_body(code), path=path).startswith("HTTP/1.1 404"), "not open yet"
    auth.push_home()
    assert post(relay.port, pair_body(code, pin="x"), path=path).startswith("HTTP/1.1 404")
    assert post(relay.port, pair_body(code, name="Not A Name!"), path=path).startswith("HTTP/1.1 404")
    assert post(relay.port, pair_body(code, port=0), path=path).startswith("HTTP/1.1 404")
    assert post(relay.port, b"{not json", path=path).startswith("HTTP/1.1 404")
    assert post(relay.port, pair_body(code, addr="a" * 2000), path=path).startswith("HTTP/1.1 404"), "too big"
    other = "2222" if code != "2222" else "3333"
    assert post(relay.port, pair_body(other), path=path).startswith("HTTP/1.1 404"), "unknown code"
    assert post(relay.port, pair_body(code.lower()), path=path) == "HTTP/1.1 204 No Content"
    # rate: a burst of 10, then about one a second
    answers = [post(relay.port, pair_body(code, pin=f"{i:02x}" * 32), path=path) for i in range(14)]
    assert any(a.startswith("HTTP/1.1 404") for a in answers)
    m = relay.metrics()
    assert m["pairing_requests"] <= 12 and m["pairing_requests_dropped"] >= 8
    auth.push_home()
    pairing = auth.last_report["pairing"]
    assert len(pairing) == 1, "one request per code and address: the newest"
    assert set(pairing[0]) == {"code", "name", "addr", "port", "pin", "seen", "t"}


def test_a_relay_without_an_admin_key_never_takes_pairing_requests(relay_factory):
    relay = relay_factory("--max-auth-failures", "0")
    assert post(relay.port, pair_body("ABCD"), path="/.well-known/satmux/pair").startswith("HTTP/1.1 404")


def connect(relay, psk):
    async def go():
        return await Carrier.connect("127.0.0.1", relay.port, psk, relay.pin, proto=5)
    loop = asyncio.new_event_loop()
    return loop, loop.run_until_complete(go())


def test_per_device_status_is_reported_and_merged(home):
    auth, relay, pub = home
    auth.add_device(label="Laptop")
    auth.push_home()
    psk = satmux.relay_key(bytes.fromhex(auth.devices()["phone"]["key"]), "home.example")
    loop, c = connect(relay, psk)
    try:
        auth.push_home()
        devs = auth.last_report["devices"]
        assert devs["phone"]["connected"] is True and devs["phone"]["carriers"] == 1
        assert abs(devs["phone"]["last_seen"] - time.time()) < 30
        assert devs["laptop"] == {"connected": False, "last_seen": None, "carriers": 0}
        st = {d["name"]: d for d in ctl.Console(auth, None).state()["devices"]}
        assert (st["phone"]["connected"], st["phone"]["via"]) == (True, "Home")
        assert (st["laptop"]["connected"], st["laptop"]["last_seen"], st["laptop"]["via"]) == (False, None, None)
    finally:
        c.close()
        loop.close()
    deadline = time.time() + 5
    while time.time() < deadline:
        auth.push_home()
        if not auth.last_report["devices"]["phone"]["connected"]:
            break
        time.sleep(0.2)
    phone = auth.last_report["devices"]["phone"]
    assert phone["connected"] is False and phone["carriers"] == 0 and phone["last_seen"]
    st = {d["name"]: d for d in ctl.Console(auth, None).state()["devices"]}
    assert st["phone"]["connected"] is False and st["phone"]["last_seen"] == phone["last_seen"]
    assert b"127.0.0.1" not in json.dumps(auth.last_report["devices"]).encode()


def test_device_status_from_several_servers(tmp_path):
    now = [10_000.0]
    auth = ctl.Authority(str(tmp_path / "d"), "vpn.example.com", clock=lambda: now[0])
    for label in ("Phone", "Laptop", "Tablet"):
        auth.add_device(label=label)
    auth.add_server("Parents’ House", "203.0.113.7")
    auth.add_server("Cabin", "198.51.100.4")
    auth.last_push = now[0] - 5
    auth.last_report = {"devices": {"phone": {"connected": False, "last_seen": 9000, "carriers": 0},
                                    "laptop": {"connected": True, "last_seen": 9995, "carriers": 2}}}
    auth.server_status["parents-house.vpn.example.com"] = {
        "last_push": now[0] - 3, "last_error": None,
        "last_report": {"devices": {"phone": {"connected": True, "last_seen": 9997, "carriers": 1},
                                    "laptop": {"connected": True, "last_seen": 9997, "carriers": 1}}}}
    auth.server_status["cabin.vpn.example.com"] = {   # not reached for an hour: its "connected" is stale
        "last_push": now[0] - 3600, "last_error": "down",
        "last_report": {"devices": {"tablet": {"connected": True, "last_seen": 6400, "carriers": 1}}}}
    st = {d["name"]: d for d in ctl.Console(auth, None).state()["devices"]}
    assert (st["phone"]["connected"], st["phone"]["via"], st["phone"]["last_seen"]) == (True, "Parents’ House", 9997)
    assert (st["laptop"]["connected"], st["laptop"]["via"]) == (True, "Home"), "home first"
    assert (st["tablet"]["connected"], st["tablet"]["via"], st["tablet"]["last_seen"]) == (False, None, 6400)


def test_console_pairing_api(home):
    from test_console import call
    auth, relay, pub = home
    srv = ctl.serve_health(0, "home.example", ctl.State(), 300, ctl.Console(auth, None))
    url = f"http://127.0.0.1:{srv.server_port}"
    try:
        assert call(url, "/api/servers/pair", {"label": "Cabin"}, csrf=False)[0] == 403
        code, body, _ = call(url, "/api/servers/pair", {"label": "Cabin"})
        p = json.loads(body)
        assert code == 200 and p["name"] == "cabin.home.example" and p["code"] in p["command"]
        assert call(url, "/api/servers/pair", {"label": ""})[0] == 400
        auth.take_pairing([{"code": p["code"], "name": p["name"], "addr": "", "port": 1, "pin": "ab" * 32,
                            "seen": "127.0.0.1", "t": 1}])
        (req,) = json.loads(call(url, "/api/state")[1])["pairing"]
        assert set(req) == {"id", "code", "label", "name", "addr"} and req["addr"] == "127.0.0.1:1"
        code, body, _ = call(url, f"/api/pairing/{req['id']}/approve", {})
        assert code == 200 and json.loads(body)["name"] == "cabin.home.example" and "not reached" in json.loads(body)["push"]
        assert call(url, f"/api/pairing/{req['id']}/decline", {})[0] == 404
        assert call(url, f"/api/pairing/{req['id']}/approve", {})[0] == 400
        state = json.loads(call(url, "/api/state")[1])
        assert state["pairing"] == [] and [s["name"] for s in state["servers"]] == ["home.example", "cabin.home.example"]
    finally:
        srv.shutdown()
