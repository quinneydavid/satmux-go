"""Your Servers: servers you run besides the home relay, each with its own name and keyring."""
import json
import os
import urllib.parse

import pytest

import satmux
import satmuxctl as ctl
from test_authority import home  # noqa: F401  (fixture: authority + a real relay)
from test_console import call, console  # noqa: F401


@pytest.fixture
def auth(tmp_path):
    return ctl.Authority(str(tmp_path / "data"), "vpn.example.com", regions=["nl"])


def test_add_rename_remove_server(auth):
    s = auth.add_server("Parents’ House", "203.0.113.7")
    assert s["name"] == "parents-house.vpn.example.com" and s["addr"] == "203.0.113.7:8444" and s["pin"] is None
    assert auth.add_server("Office", "198.51.100.4:993", name="Relay.Office.Example.")["name"] == "relay.office.example"
    assert [x["label"] for x in auth.servers()] == ["Home", "Parents’ House", "Office"]
    assert auth.servers()[0]["home"] and auth.servers()[0]["name"] == "vpn.example.com"
    assert auth.rename_server("parents-house.vpn.example.com", "  Mum  and Dad ") == "Mum and Dad"
    assert auth.rename_server("vpn.example.com", "Apartment") == "Apartment"
    assert [x["label"] for x in auth.servers()] == ["Apartment", "Mum and Dad", "Office"]
    with pytest.raises(ctl.CloudError, match="can't be removed"):
        auth.remove_server("vpn.example.com")
    assert auth.remove_server("relay.office.example") and not auth.remove_server("relay.office.example")
    assert [x["name"] for x in auth.extra_servers()] == ["parents-house.vpn.example.com"]
    assert oct(os.stat(os.path.join(auth.dir, "servers.json")).st_mode & 0o777) == "0o600"


@pytest.mark.parametrize("label,addr,name,error", [
    ("", "203.0.113.7", None, "Enter a name."),
    ("x" * 41, "203.0.113.7", None, "Name is too long."),
    ("Cabin", "", None, "Address not valid."),
    ("Cabin", "203.0.113.7:0", None, "Address not valid."),
    ("Cabin", "203.0.113.7:http", None, "Address not valid."),
    ("Cabin", "bad host!", None, "Address not valid."),
    ("Cabin", "203.0.113.7", "not a name", "Server name not valid."),
    ("Cabin", "203.0.113.7", "vpn.example.com", "A server with that name exists."),
    ("NL", "203.0.113.7", None, "reserved"),
])
def test_server_validation(auth, label, addr, name, error):
    with pytest.raises(ctl.CloudError, match=error):
        auth.add_server(label, addr, name)


def test_duplicate_servers(auth):
    auth.add_server("Cabin", "203.0.113.7")
    with pytest.raises(ctl.CloudError, match="A server with that name exists."):
        auth.add_server("cabin", "203.0.113.8")
    with pytest.raises(ctl.CloudError, match="A server with that address exists."):
        auth.add_server("Lake", "203.0.113.7:8444")
    assert ctl.parse_addr("[2001:db8::1]:993") == ("2001:db8::1", 993)
    assert ctl.parse_addr("Relay.Example.com") == ("relay.example.com", 8444)


def test_device_labels_and_ids(auth):
    assert auth.add_device(label="Work Laptop", kind="mac") == "work-laptop"
    assert auth.add_device(label="Work  Laptop") == "work-laptop-2"
    assert auth.add_device(label="Ünïcode ✈") == "n-code"
    assert auth.add_device(label="✈✈") == "device"
    assert auth.add_device("phone") == "phone"
    devs = auth.devices()
    assert devs["work-laptop"]["label"] == "Work Laptop" and "label" not in devs["phone"]
    assert auth.device_label("phone") == "phone" and auth.device_label("work-laptop-2") == "Work Laptop"
    assert auth.rename_device("phone", "Dad’s iPhone") == "Dad’s iPhone"
    assert auth.device_label("phone") == "Dad’s iPhone"
    with pytest.raises(ctl.CloudError, match="Enter a name."):
        auth.rename_device("phone", "  ")
    with pytest.raises(ctl.CloudError, match="no device"):
        auth.rename_device("nope", "x")
    with pytest.raises(ctl.CloudError):
        auth.add_device("bad name")


def test_extra_server_gets_its_keyring_and_pin(home, relay_factory, tmp_path):  # noqa: F811
    auth, relay = home
    name = "cabin.home.example"
    other = relay_factory("--allow-cidr", "127.0.0.0/8", "--admin-pubkey", str(tmp_path / "admin.pub"),
                          "--admin-from", "127.0.0.0/8", "--relay-name", name, keys={"bootstrap": os.urandom(32)})
    auth.add_device(label="Phone")
    auth.push_home()
    auth.add_server("Cabin", f"127.0.0.1:{other.port}")
    assert "srv=" not in auth.profile("phone"), "only servers whose certificate is known"
    assert auth.push_servers() == {name: f"pushed 1 device key(s) to {name}"}
    assert auth.extra_servers()[0]["pin"] == other.pin.hex()
    key = bytes.fromhex(auth.devices()["phone"]["key"])
    assert open(other.keyring).read() == f"phone {satmux.relay_key(key, name).hex()}\n"
    uri = auth.profile("phone")
    assert ctl.parse_servers(uri) == [{"name": name, "port": 8444, "pin": other.pin.hex(), "label": "Cabin"}]
    st = auth.server_status[name]
    assert st["last_error"] is None and st["last_push"] and "health" in st["last_report"]


def test_profile_keeps_every_existing_parameter(home):  # noqa: F811
    auth, relay = home
    auth.add_device("phone")
    auth.push_home()
    before = auth.profile("phone")
    auth.add_server("Parents’ House & Co ~ 2", "203.0.113.7")
    auth._learn_pin("parents-house-co-2.home.example", "ab" * 32)
    after = auth.profile("phone")
    assert after.startswith(before + "&srv=")
    old, new = satmux.parse_profile_uri(before), satmux.parse_profile_uri(after)
    assert old == new, "apps that do not know srv read the same profile"
    pairs = urllib.parse.parse_qsl(urllib.parse.urlsplit(after).query)
    assert [k for k, _ in pairs] == ["pin", "name", "proto", "alt", "kd", "relay", "relay", "srv"]
    assert ctl.parse_servers(after) == [{"name": "parents-house-co-2.home.example", "port": 8444, "pin": "ab" * 32,
                                         "label": "Parents’ House & Co ~ 2"}]


def test_a_failing_server_does_not_stop_the_others(home, monkeypatch):  # noqa: F811
    auth, relay = home
    auth.add_device("phone")
    auth.add_server("Gone", "127.0.0.1:1")
    real = auth.push_to
    seen = []

    def push_to(host, port, relay_name, pin, regions=None, **kw):
        seen.append(relay_name)
        if relay_name == "lake.home.example":
            return {"health": {"version": "9.9.9", "tun_sessions": 3}}, "cd" * 32
        return real(host, port, relay_name, pin, regions, **kw)
    monkeypatch.setattr(auth, "push_to", push_to)
    auth.add_server("Lake", "198.51.100.9")
    out = auth.push_servers()
    assert out["gone.home.example"].startswith("failed:") and "127.0.0.1:1" in out["gone.home.example"]
    assert out["lake.home.example"].startswith("pushed")
    assert seen == ["gone.home.example", "lake.home.example"]
    assert auth.push_home().startswith("pushed")
    assert auth.server_status["gone.home.example"]["last_error"]
    states = {s["name"]: s for s in ctl.Console(auth, None).servers()}
    assert states["home.example"]["state"] == "running" and states["home.example"]["home"]
    assert states["gone.home.example"]["state"] == "failing" and "127.0.0.1:1" in states["gone.home.example"]["error"]
    assert (states["lake.home.example"]["state"], states["lake.home.example"]["connected"],
            states["lake.home.example"]["version"]) == ("running", 3, "9.9.9")


def test_dns_only_for_public_addresses_under_the_base(auth, monkeypatch):
    calls = []
    monkeypatch.setattr(ctl, "public_ip", lambda ip: str(ip).startswith("203.0.113."))  # stand-in for a public IP

    class DNS:
        def ensure(self, name, ip):
            calls.append(("ensure", name, ip))

        def remove(self, name):
            calls.append(("remove", name))
    auth.dns = DNS()
    for label, addr, name in (("Cloud", "203.0.113.7", None), ("Lan", "198.51.100.5", None),
                              ("Named", "relay.example.net", None), ("Elsewhere", "198.51.100.8", "relay.example.net")):
        auth.add_server(label, addr, name)
    auth.push_servers()   # no devices: nothing pushed, the names are still kept
    auth.push_servers()
    assert calls == [("ensure", "cloud.vpn.example.com", "203.0.113.7")]
    auth.remove_server("cloud.vpn.example.com")
    auth.remove_server("lan.vpn.example.com")
    assert calls[-1] == ("remove", "cloud.vpn.example.com") and len(calls) == 2


def test_console_servers_and_labels(console):  # noqa: F811
    url, auth, relay = console
    code, body, _ = call(url, "/api/devices", {"label": "Work Laptop", "kind": "mac"})
    assert code == 200 and json.loads(body)["name"] == "work-laptop"
    assert call(url, "/api/devices/work-laptop/rename", {"label": "Old Laptop"})[0] == 200
    assert call(url, "/api/devices/work-laptop/rename", {"label": ""})[0] == 400
    assert call(url, "/api/servers", {"label": "Cabin", "addr": "127.0.0.1:1"}, csrf=False)[0] == 403
    code, body, _ = call(url, "/api/servers", {"label": "Cabin", "addr": "127.0.0.1:1"})
    assert code == 200 and json.loads(body)["name"] == "cabin.home.example" and "not reached" in json.loads(body)["push"]
    assert call(url, "/api/servers", {"label": "Cabin", "addr": "127.0.0.2"})[0] == 400
    assert call(url, "/api/servers", {"label": "Lake", "addr": "nope:x"})[0] == 400
    assert call(url, "/api/servers/cabin.home.example/rename", {"label": "Lake House"})[0] == 200
    assert call(url, "/api/servers/home.example/rename", {"label": "Apartment"})[0] == 200
    state = json.loads(call(url, "/api/state")[1])
    assert [(d["name"], d["label"]) for d in state["devices"]] == [("work-laptop", "Old Laptop")]
    home_s, cabin = state["servers"]
    assert home_s["home"] and home_s["label"] == "Apartment" and home_s["state"] == "running"
    assert home_s["addr"] == auth.home_addr and home_s["connected"] is not None and home_s["version"]
    assert (cabin["label"], cabin["name"], cabin["addr"], cabin["home"], cabin["state"]) == \
        ("Lake House", "cabin.home.example", "127.0.0.1:1", False, "failing")
    assert call(url, "/api/servers/home.example/remove", {})[0] == 400
    assert call(url, "/api/servers/cabin.home.example/remove", {})[0] == 200
    assert call(url, "/api/servers/cabin.home.example/remove", {})[0] == 404
    assert [s["name"] for s in json.loads(call(url, "/api/state")[1])["servers"]] == ["home.example"]
