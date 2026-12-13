"""satmuxctl as the key authority: device keys, signed pushes to a real relay, profiles, region bundles."""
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
from wire import Carrier


@pytest.fixture
def home(relay_factory, tmp_path):
    auth = ctl.Authority(str(tmp_path / "data"), "home.example", regions=["nl", "sg"])
    pub = tmp_path / "admin.pub"
    pub.write_text(auth.public_key_pem())
    relay = relay_factory("--allow-cidr", "127.0.0.0/8", "--admin-pubkey", str(pub), "--admin-from", "127.0.0.0/8",
                          "--relay-name", "home.example", keys={"bootstrap": os.urandom(32)})
    auth.home_addr = f"127.0.0.1:{relay.port}"
    return auth, relay


def connects(relay, psk):
    async def go():
        c = await Carrier.connect("127.0.0.1", relay.port, psk, relay.pin, proto=5)
        c.close()
    try:
        asyncio.run(go())
        return True
    except Exception:
        return False


def test_add_device_pushes_and_the_profile_works(home):
    auth, relay = home
    auth.add_device("phone")
    with pytest.raises(ctl.CloudError, match="pin is not known"):
        auth.profile("phone")
    assert auth.push_home() == "pushed 1 device key(s) to home.example"
    uri = auth.profile("phone")
    prof = satmux.parse_profile_uri(uri)
    assert prof["kd"] and prof["host"] == "home.example" and prof["port"] == 8444 and prof["alt_ports"] == [993, 443]
    assert prof["pin"] == relay.pin, "pin learned on first contact"
    # "vpns" only from satmux.py: the Rust relay ignores VPNs (satmuxctl shows "Server Needs Update")
    assert set(auth.last_report) - {"vpns"} == {"relay", "exits", "health", "wants", "devices", "pairing"}, "exits, health, devices"
    assert [r["host"] for r in prof["relays"]] == ["nl.home.example", "sg.home.example"]
    eps = satmux.profile_endpoints(prof)
    deadline = time.time() + 5
    while time.time() < deadline and not connects(relay, eps[0]["psk"]):
        time.sleep(0.1)
    assert connects(relay, eps[0]["psk"])
    assert not connects(relay, prof["psk"]), "the device key itself is never on a relay"
    assert prof["psk"].hex() not in open(relay.keyring).read()
    # a second device, then removing the first
    auth.add_device("laptop")
    auth.push_home()
    phone_key = eps[0]["psk"]
    auth.remove_device("phone")
    auth.push_home()
    deadline = time.time() + 5
    while time.time() < deadline and connects(relay, phone_key):
        time.sleep(0.1)
    assert not connects(relay, phone_key)
    lap = satmux.profile_endpoints(satmux.parse_profile_uri(auth.profile("laptop")))[0]["psk"]
    assert connects(relay, lap)


def test_region_bundle_matches_the_profile(home):
    auth, relay = home
    auth.add_device("phone")
    auth.push_home()
    prof = satmux.parse_profile_uri(auth.profile("phone"))
    b = json.loads(auth.region_bundle("nl"))
    nl = [r for r in prof["relays"] if r["host"] == "nl.home.example"][0]
    assert b["name"] == "nl.home.example" and bytes.fromhex(b["pin"]) == nl["pin"]
    assert b["keyring"] == f"phone {satmux.relay_key(prof['psk'], 'nl.home.example').hex()}\n"
    assert json.loads(auth.region_bundle("nl"))["pin"] == b["pin"], "region certificate made once"


def test_refuses_to_push_when_the_home_relay_certificate_changes(home):
    auth, relay = home
    auth.add_device("phone")
    auth.push_home()
    data = json.load(open(os.path.join(auth.dir, "home.json")))
    data["pin"] = "00" * 32
    json.dump(data, open(os.path.join(auth.dir, "home.json"), "w"))
    with pytest.raises(ctl.CloudError, match="another certificate"):
        auth.push_home()


def test_files_are_private(home):
    auth, relay = home
    auth.add_device("phone")
    for name in ("admin.key", "devices.json"):
        assert oct(os.stat(os.path.join(auth.dir, name)).st_mode & 0o777) == "0o600"
    assert oct(os.stat(auth.dir).st_mode & 0o777) == "0o700"
    with pytest.raises(ctl.CloudError):
        auth.add_device("bad name; rm")
    with pytest.raises(ctl.CloudError, match="exists"):
        auth.add_device("phone")


def test_cli_device_add_and_list(home, monkeypatch, capsys):
    auth, relay = home
    monkeypatch.setenv("SATMUX_DATA", auth.dir)
    monkeypatch.setenv("SATMUX_DNS_NAME", "home.example")
    monkeypatch.setenv("SATMUX_REGIONS", "nl")
    monkeypatch.setenv("SATMUX_HOME_RELAY", auth.home_addr)
    assert ctl.main(["device", "add", "tablet"]) == 0
    out = capsys.readouterr().out
    assert "pushed 1 device key(s)" in out and "satmux://" in out
    assert ctl.main(["device", "list"]) == 0
    assert capsys.readouterr().out.startswith("tablet ")
    assert ctl.main(["admin-pubkey"]) == 0
    assert "BEGIN PUBLIC KEY" in capsys.readouterr().out


def test_relay_userdata_carries_the_admin_key(tmp_path, home):
    auth, relay = home
    pub = tmp_path / "pub.pem"
    pub.write_text(auth.public_key_pem())
    r = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "relay-userdata.py"), "--ref", "HEAD",
                        "--host", "home.example", "--keys", "bootstrap", "--admin-pubkey", str(pub),
                        "--admin-from", "192.0.2.0/24"], capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 0, r.stderr
    assert "--admin-pubkey /opt/satmux-release/admin.pub --admin-from 192.0.2.0/24" in r.stdout
    priv = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "relay-userdata.py"), "--ref", "HEAD",
                           "--host", "home.example", "--admin-pubkey", auth.signing_key, "--admin-from", "198.51.100.0/24"],
                          capture_output=True, text=True, cwd=ROOT)
    assert priv.returncode != 0 and "not a PEM public key" in priv.stderr
