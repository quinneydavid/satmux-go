"""VPNs on your own servers: profiles imported on the page, pushed (signed, keys in memory only) to the
server they run on, and chosen by devices through the tunnel gateway. The WireGuard layer is replaced
by satmux.TestLink (or a fake) here: no wireguard-go is needed. With SATMUX_RELAY the real-relay tests
run against the Rust relay (make test-rust-relay)."""
import asyncio
import base64
import ipaddress
import json
import os
import time
import types
import urllib.error
import urllib.request

import pytest

import satmux
import satmuxctl as ctl
from test_authority import home  # noqa: F401  (fixture: authority + a real relay)
from test_console import call, console  # noqa: F401


def fake_key(n: int) -> str:
    """An obviously fake WireGuard key (32 equal bytes)."""
    return base64.b64encode(bytes([n]) * 32).decode()


PRIV, PUB, PSK = fake_key(1), fake_key(2), fake_key(3)

# Tests of satmux.py's own VpnManager and Server code; the Rust relay has the same tests in
# rust/satmux-relay/src/vpn.rs.
python_relay_only = pytest.mark.skipif(bool(os.environ.get("SATMUX_RELAY")),
                                       reason="satmux.py internals (the Rust relay's are in rust/satmux-relay/src/vpn.rs)")

WG_CONF = f"""# Office VPN
[Interface]
PrivateKey = {PRIV}
Address = 198.51.100.2/32, 2001:db8::2/128
DNS = 198.51.100.1, corp.example.com
MTU = 1380
PostUp = echo never run   ; ignored

[Peer]
PublicKey = {PUB}
PresharedKey = {PSK}
Endpoint = 198.51.100.7:51820
AllowedIPs = 198.51.100.0/24, 203.0.113.128/25
PersistentKeepalive = 21
"""

AWG_CONF = f"""[Interface]
PrivateKey = {PRIV}
Address = 203.0.113.2/32
DNS = 203.0.113.1
Jc = 4
Jmin = 40
Jmax = 70
S1 = 15
S2 = 68
H1 = 1234567
H2 = 2345678
H3 = 3456789
H4 = 4567890

[Peer]
PublicKey = {PUB}
Endpoint = [2001:db8::7]:443
AllowedIPs = 0.0.0.0/0, ::/0
"""


# ---------------------------------------------------------------- profiles
def test_wireguard_profile():
    c = ctl.parse_wg_conf(WG_CONF)
    assert c["type"] == "wireguard"
    assert c["interface"] == {"private_key": PRIV, "addresses": ["198.51.100.2/32", "2001:db8::2/128"], "dns": ["198.51.100.1"],
                              "domains": ["corp.example.com"], "mtu": 1380, "awg": {}}
    assert c["peer"] == {"public_key": PUB, "preshared_key": PSK, "endpoint": "198.51.100.7:51820",
                         "allowed_ips": ["198.51.100.0/24", "203.0.113.128/25"], "keepalive": 21}
    assert not ctl.vpn_is_exit(c)
    assert "postup" not in json.dumps(c).lower()
    p = ctl.vpn_preview(c)
    assert p == {"type": "wireguard", "type_name": "WireGuard", "endpoint": "198.51.100.7:51820",
                 "addresses": ["198.51.100.0/24", "203.0.113.128/25"], "dns": ["198.51.100.1"], "domains": ["corp.example.com"],
                 "exit": False}
    assert PRIV not in json.dumps(p) and PSK not in json.dumps(p)


def test_amneziawg_profile():
    c = ctl.parse_wg_conf(AWG_CONF)
    assert c["type"] == "amneziawg"
    assert c["interface"]["awg"] == {"jc": 4, "jmin": 40, "jmax": 70, "s1": 15, "s2": 68,
                                     "h1": 1234567, "h2": 2345678, "h3": 3456789, "h4": 4567890}
    assert c["peer"]["endpoint"] == "[2001:db8::7]:443" and c["peer"]["preshared_key"] is None
    assert c["peer"]["keepalive"] == 25 and c["interface"]["mtu"] is None
    assert ctl.vpn_is_exit(c) and ctl.vpn_preview(c)["type_name"] == "AmneziaWG"


@pytest.mark.parametrize("conf,error", [
    ("", "Not a WireGuard profile."),
    ("hello", "Not a WireGuard profile."),
    (WG_CONF.replace("[Peer]", "[Interface]"), "Not a WireGuard profile."),
    (WG_CONF + "\n[Peer]\nPublicKey = " + PUB + "\n", "Only one peer is supported."),
    (WG_CONF.replace(f"PrivateKey = {PRIV}", "PrivateKey = nope"), "Private key not valid."),
    (WG_CONF.replace(f"PrivateKey = {PRIV}\n", ""), "Profile has no private key."),
    (WG_CONF.replace(f"PublicKey = {PUB}", "PublicKey = " + base64.b64encode(b"x" * 16).decode()), "Public key not valid."),
    (WG_CONF.replace("198.51.100.7:51820", "198.51.100.7"), "Endpoint not valid."),
    (WG_CONF.replace("Endpoint = 198.51.100.7:51820\n", ""), "Endpoint not valid."),
    (WG_CONF.replace("198.51.100.2/32, 2001:db8::2/128", "2001:db8::2/128"), "needs an IPv4 address"),
    (WG_CONF.replace("198.51.100.0/24, 203.0.113.128/25", "198.51.100.0/99"), "Allowed IPs not valid."),
    (WG_CONF.replace("MTU = 1380", "MTU = 70000"), "MTU not valid."),
    (AWG_CONF.replace("Jc = 4", "Jc = -1"), "AmneziaWG settings not valid."),
    (WG_CONF + "#" * 9000, "File is too large."),
])
def test_profile_errors(conf, error):
    with pytest.raises(ctl.CloudError, match=error):
        ctl.parse_wg_conf(conf)


# ---------------------------------------------------------------- satmuxctl: storing and pushing
@pytest.fixture
def auth(tmp_path):
    a = ctl.Authority(str(tmp_path / "data"), "vpn.example.com", regions=["nl"])
    a.add_device(label="Phone")
    a.add_device(label="Laptop")
    a.add_server("Cabin", "203.0.113.7")
    return a


def test_add_edit_remove(auth):
    v = auth.add_vpn("Office", WG_CONF, "vpn.example.com", ["phone"])
    assert v["server"] == "vpn.example.com" and v["devices"] == ["phone"] and v["on"] and len(v["id"]) == 8
    assert oct(os.stat(os.path.join(auth.dir, "vpns.json")).st_mode & 0o777) == "0o600"
    assert auth.rename_vpn(v["id"], "  Head  Office ") == "Head Office"
    assert auth.set_vpn_server(v["id"], "cabin.vpn.example.com") == "cabin.vpn.example.com"
    assert auth.set_vpn_devices(v["id"], ["laptop", "phone", "phone"]) == ["laptop", "phone"]
    assert auth.set_vpn_on(v["id"], False) is False
    assert auth.vpns_for("cabin.vpn.example.com") == [], "off: not sent, the server forgets it"
    auth.set_vpn_on(v["id"], True)
    with pytest.raises(ctl.CloudError, match="Remove this server’s VPNs first."):
        auth.remove_server("cabin.vpn.example.com")
    assert auth.remove_vpn(v["id"]) and not auth.remove_vpn(v["id"])
    assert auth.remove_server("cabin.vpn.example.com")


@pytest.mark.parametrize("args,error", [
    (("", WG_CONF, "vpn.example.com", []), "Enter a name."),
    (("Office", "nope", "vpn.example.com", []), "Not a WireGuard profile."),
    (("Office", WG_CONF, "nl.vpn.example.com", []), "Choose a server."),   # never on a region
    (("Office", WG_CONF, "elsewhere.example", []), "Choose a server."),
    (("Office", WG_CONF, "vpn.example.com", ["tablet"]), "Device not found."),
])
def test_add_validation(auth, args, error):
    with pytest.raises(ctl.CloudError, match=error):
        auth.add_vpn(*args)


def test_edit_validation(auth):
    vid = auth.add_vpn("Office", WG_CONF, "vpn.example.com", [])["id"]
    for fn, value, error in [(auth.set_vpn_on, "yes", "Choose On or Off."), (auth.set_vpn_devices, "phone", "Choose devices."),
                             (auth.set_vpn_server, "nl.vpn.example.com", "Choose a server."),
                             (auth.rename_vpn, "", "Enter a name.")]:
        with pytest.raises(ctl.CloudError, match=error):
            fn(vid, value)
    with pytest.raises(ctl.CloudError, match="VPN not found."):
        auth.rename_vpn("nope", "x")


@pytest.mark.parametrize("host,file,name", [
    ("k7xq2m9p4v.d.firewalla.example", "", "Firewalla"),
    ("office.example.com", "", "Office"),
    ("vpn.example.com", "", "VPN"),
    ("home.example.net", "", "Home VPN"),
    ("198.51.100.7", "", "VPN"),
    ("2001:db8::1", "", "VPN"),
    ("office.example.com", "C:\\Users\\me\\lab-net.conf", "lab net"),
    ("office.example.com", "Home.ovpn", "Home VPN"),
    ("", "", "VPN"),
])
def test_suggested_names(host, file, name):
    assert ctl.vpn_suggested_name(host, file) == name


def test_names_may_not_equal_an_exit_or_another_vpn(auth):
    office = auth.add_vpn("Office", WG_CONF, "vpn.example.com", [])
    for label in ("Automatic", "home", "Cabin", "Amsterdam", "OFFICE"):
        with pytest.raises(ctl.CloudError, match="Name already used."):
            auth.add_vpn(label, WG_CONF, "vpn.example.com", [])
    lab = auth.add_vpn("Lab", WG_CONF, "vpn.example.com", [])
    with pytest.raises(ctl.CloudError, match="Name already used."):
        auth.rename_vpn(lab["id"], "office")
    assert auth.rename_vpn(office["id"], "office") == "office", "its own name, another case"
    # the suggestion steps around names in use
    conf = ctl.parse_vpn_conf(WG_CONF)
    assert auth.suggest_vpn_name(conf, "Cabin.conf") == "Cabin VPN"
    assert auth.suggest_vpn_name(conf, "") == "VPN"


def test_clashing_names_are_renamed_once(auth):
    auth.add_vpn("Office", WG_CONF, "vpn.example.com", [])
    vpns = auth.vpns()
    vpns[0]["label"] = "Home"
    vpns.append(dict(vpns[0], id="b", label="home"))
    vpns.append(dict(vpns[0], id="c", label="Cabin"))
    auth._save_vpns(vpns)
    again = ctl.Authority(auth.dir, auth.base)
    assert [v["label"] for v in again.vpns()] == ["Home VPN", "home VPN 2", "Cabin VPN"]
    assert [v["label"] for v in ctl.Authority(auth.dir, auth.base).vpns()] == ["Home VPN", "home VPN 2", "Cabin VPN"]


def test_each_push_carries_only_its_servers_vpns_signed(auth, tmp_path):
    office = auth.add_vpn("Office", WG_CONF, "vpn.example.com", ["phone"])
    auth.add_vpn("Away", AWG_CONF, "cabin.vpn.example.com", ["phone", "laptop"])
    auth.remove_device("laptop")
    home_vpns = auth.vpns_for("vpn.example.com")
    assert [v["label"] for v in home_vpns] == ["Office"]
    assert home_vpns[0]["interface"]["private_key"] == PRIV and home_vpns[0]["devices"] == ["phone"]
    cabin = auth.vpns_for("cabin.vpn.example.com")
    assert [v["label"] for v in cabin] == ["Away"] and cabin[0]["devices"] == ["phone"], "removed devices drop out"
    assert "preshared_key" not in cabin[0]["peer"] and "mtu" not in cabin[0]["interface"]
    assert auth.vpns_for("nl.vpn.example.com") == []
    doc = auth.signed_push("vpn.example.com", auth.keyring_for("vpn.example.com"), vpns=home_vpns)
    pub = tmp_path / "admin.pub"
    pub.write_text(auth.public_key_pem())
    assert satmux.ed25519_verify(str(pub), satmux.vpns_push_message(doc), bytes.fromhex(doc["vpns_sig"]))
    assert satmux.ed25519_verify(str(pub), satmux.keyring_push_message(doc), bytes.fromhex(doc["sig"]))
    forged = dict(doc, vpns=[dict(home_vpns[0], devices=["phone", "intruder"])])
    assert not satmux.ed25519_verify(str(pub), satmux.vpns_push_message(forged), bytes.fromhex(doc["vpns_sig"]))
    assert satmux.parse_vpn(home_vpns[0])["id"] == office["id"]
    assert "vpns" not in auth.signed_push("vpn.example.com", "x 00\n"), "older callers: no VPN field"


def test_profile_vpn_parameters(auth):
    auth._save("home.json", {"pin": "ab" * 32})
    office = auth.add_vpn("Office ~ HQ & Co", WG_CONF, "vpn.example.com", ["phone"])
    away = auth.add_vpn("Away", AWG_CONF, "vpn.example.com", ["phone"])
    auth.add_vpn("Cabin LAN", WG_CONF, "cabin.vpn.example.com", ["phone"])   # its server's pin is unknown
    auth.add_vpn("Laptop Only", WG_CONF, "vpn.example.com", ["laptop"])
    uri = auth.profile("phone")
    assert ctl.parse_vpn_params(uri) == [
        {"server": "vpn.example.com", "id": office["id"], "label": "Office ~ HQ & Co", "exit": False,
         "cidrs": ["198.51.100.0/24", "203.0.113.128/25"]},
        {"server": "vpn.example.com", "id": away["id"], "label": "Away", "exit": True, "cidrs": ["0.0.0.0/0", "::/0"]}]
    raw = [q for q in uri.split("?", 1)[1].split("&") if q.startswith("vpn=")]
    assert raw[0] == f"vpn=vpn.example.com~{office['id']}~Office%20%7E%20HQ%20%26%20Co~0~198.51.100.0/24,203.0.113.128/25"
    prof = satmux.parse_profile_uri(uri)
    assert prof["host"] == "vpn.example.com" and prof["pin"].hex() == "ab" * 32, "older parsers ignore vpn="
    auth.set_vpn_on(away["id"], False)
    assert [v["id"] for v in ctl.parse_vpn_params(auth.profile("phone"))] == [office["id"]]


def test_overlaps_on_the_same_server(auth):
    a = auth.add_vpn("Office", WG_CONF, "vpn.example.com", [])
    b = auth.add_vpn("Lab", WG_CONF.replace("198.51.100.0/24, 203.0.113.128/25", "198.51.100.128/25"), "vpn.example.com", [])
    auth.add_vpn("Exit", AWG_CONF, "vpn.example.com", [])   # an exit overlaps everything by design: never named
    auth.add_vpn("Cabin LAN", WG_CONF, "cabin.vpn.example.com", [])   # another server: devices use one at a time
    assert auth.vpn_overlaps() == {a["id"]: ["Lab"], b["id"]: ["Office"]}


# ---------------------------------------------------------------- relay: routing decisions
def relay_vpn(vid, cidrs, devices=("phone",), label=None, kind="wireguard"):
    return {"id": vid, "label": label or vid, "type": kind, "devices": list(devices),
            "interface": {"private_key": PRIV, "addresses": ["198.51.100.2/32"], "dns": ["198.51.100.1"], "domains": ["corp.example.com"]},
            "peer": {"public_key": PUB, "endpoint": "198.51.100.7:51820", "allowed_ips": list(cidrs)}}


@python_relay_only
def test_longest_prefix_wins_and_equal_prefixes_go_to_the_first():
    vpns = {v["id"]: satmux.parse_vpn(v) for v in [relay_vpn("exit", ["0.0.0.0/0", "::/0"]), relay_vpn("office", ["198.51.100.0/24"]),
                                                   relay_vpn("lab", ["198.51.100.128/25", "198.51.100.0/24"])]}
    routes = satmux.vpn_routes(vpns, "exit", ["office", "lab"])
    assert [(str(n), v) for n, v in routes] == [("198.51.100.128/25", "lab"), ("198.51.100.0/24", "office"), ("0.0.0.0/0", "exit")]
    look = lambda dst: satmux.vpn_lookup(routes, dst)  # noqa: E731
    assert (look("198.51.100.130"), look("198.51.100.9"), look("203.0.113.9")) == ("lab", "office", "exit")
    split = satmux.vpn_routes(vpns, None, ["lab"])
    assert satmux.vpn_lookup(split, "203.0.113.9") is None, "no exit: the usual way out"
    assert satmux.vpn_lookup(split, "198.51.100.200") == "lab"
    assert satmux.vpn_routes(vpns, None, []) == []
    overlaps = satmux.vpn_overlaps(vpns.values())
    assert ("office", "lab", "198.51.100.0/24", "198.51.100.128/25") in overlaps and all("exit" not in o[:2] for o in overlaps)
    assert satmux.vpn_is_exit(vpns["exit"]) and not satmux.vpn_is_exit(vpns["lab"])


class FakeLink:
    made = []

    def __init__(self, v, ifname):
        self.v, self.ifname, self.state = v, ifname, "down"
        FakeLink.made.append(self)

    def up(self):
        if self.v["label"] == "broken":
            raise RuntimeError("amneziawg-go is not installed")
        self.state = "up"

    def status(self):
        return {"state": "up", "handshake": int(time.time()) - 5, "rx": 10, "tx": 20}

    def down(self):
        self.state = "down"


@pytest.fixture
def manager():
    FakeLink.made = []
    cmds = []
    m = satmux.VpnManager(FakeLink, lambda c: cmds.append(" ".join(c)) or 0, ipaddress.ip_network("192.0.2.0/24"))
    m.cmds = cmds
    return m


@python_relay_only
def test_configure_brings_vpns_up_and_down(manager):
    assert manager.configure([relay_vpn("office", ["198.51.100.0/24"]), relay_vpn("bad id!", ["198.51.100.0/24"]),
                              relay_vpn("broken", ["203.0.113.0/26"], label="broken")])
    assert list(manager.vpns) == ["office", "broken"] and manager.links["office"].ifname == "smxvoffice"
    assert manager.errors == {"broken": "amneziawg-go is not installed"}
    assert not manager.configure([relay_vpn("office", ["198.51.100.0/24"]), relay_vpn("broken", ["203.0.113.0/26"], label="broken")])
    first = manager.links["office"]
    st = manager.status()
    assert st["office"] == {"state": "up", "handshake_age": 5, "rx": 10, "tx": 20}
    assert st["broken"] == {"state": "error", "error": "amneziawg-go is not installed"}
    assert manager.configure([relay_vpn("office", ["198.51.100.0/24"], ["laptop"], label="HQ"),
                              relay_vpn("broken", ["203.0.113.0/26"], label="broken")])
    assert manager.links["office"] is first and manager.vpns["office"]["label"] == "HQ", "a new label keeps the tunnel up"
    assert manager.configure([relay_vpn("office", ["198.51.100.0/25"])]), "a changed profile restarts"
    assert first.state == "down" and manager.links["office"] is not first and "broken" not in manager.vpns
    assert manager.configure([])
    assert all(link.state == "down" for link in FakeLink.made) and manager.vpns == {} and manager.links == {}


@python_relay_only
def test_device_choice_through_the_gateway_api(manager):
    manager.configure([relay_vpn("exit", ["0.0.0.0/0"], ["phone"]), relay_vpn("office", ["198.51.100.0/24"], ["phone", "laptop"]),
                       relay_vpn("lab", ["198.51.100.128/25"], ["phone"])])
    sel = lambda dev, body: manager.select(dev, json.dumps(body).encode() if isinstance(body, dict) else body)  # noqa: E731
    assert sel(None, {"exit": "exit"})[0].startswith("403")
    assert sel("phone", b"[1]")[0].startswith("400")
    assert sel("phone", {"exit": "office"})[0].startswith("400"), "a VPN that reaches only some ranges is never an exit"
    assert sel("phone", {"on": ["exit"]})[0].startswith("400"), "an exit is chosen as the exit"
    assert sel("laptop", {"on": ["lab"]})[0].startswith("400"), "only the devices it is shared with"
    assert sel("phone", {"on": "office"})[0].startswith("400")
    code, doc = sel("phone", {"exit": "exit", "on": ["office", "lab"]})
    assert code == "200 OK" and doc["exit"] == "exit" and doc["on"] == ["office", "lab"]
    assert doc["overlaps"] == [{"a": "office", "b": "lab", "cidr_a": "198.51.100.0/24", "cidr_b": "198.51.100.128/25"}]
    assert [v["id"] for v in doc["vpns"]] == ["exit", "office", "lab"] and doc["vpns"][0]["exit"] is True
    assert doc["vpns"][1] == {"id": "office", "label": "office", "exit": False, "cidrs": ["198.51.100.0/24"], "dns": ["198.51.100.1"],
                              "domains": ["corp.example.com"], "state": "connecting"}
    assert PRIV not in json.dumps(doc) and PUB not in json.dumps(doc), "devices never see a key"
    assert manager.lookup("phone", "198.51.100.130") == "lab" and manager.lookup("phone", "203.0.113.77") == "exit"
    assert sel("phone", {"on": ["office"]})[1]["exit"] == "exit", "a field left out stays"
    assert manager.lookup("laptop", "198.51.100.1") is None
    assert sel("laptop", {"on": ["office"]})[0] == "200 OK"
    # the push takes the office VPN away from the phone: its choice follows
    manager.configure([relay_vpn("exit", ["0.0.0.0/0"], ["phone"]), relay_vpn("office", ["198.51.100.0/24"], ["laptop"])])
    assert manager.choice == {"phone": {"exit": "exit", "on": []}, "laptop": {"exit": None, "on": ["office"]}}
    assert sel("phone", {"exit": None})[1]["exit"] is None and "phone" not in manager.choice


@python_relay_only
def test_routes_per_device_address(manager):
    manager.configure([relay_vpn("exit", ["0.0.0.0/0"]), relay_vpn("office", ["198.51.100.0/24"]),
                       relay_vpn("down", ["203.0.113.0/26"], label="broken")])
    manager.select("phone", b'{"exit": "exit", "on": ["office", "down"]}')
    manager.sync_sessions({"192.0.2.5": "phone", "192.0.2.6": "laptop"}, 1)
    t = str(satmux.VPN_TABLE_BASE + 5)
    assert manager.cmds == [
        f"ip route flush table {t}",
        f"ip route replace blackhole 203.0.113.0/26 table {t} metric 4096",   # not running: dropped, never out the usual way
        f"ip route replace blackhole 198.51.100.0/24 table {t} metric 4096",   # under each route, for when its interface goes
        f"ip route replace 198.51.100.0/24 dev smxvoffice table {t}",
        f"ip route replace blackhole 0.0.0.0/0 table {t} metric 4096",
        f"ip route replace 0.0.0.0/0 dev smxvexit table {t}",
        f"ip route replace throw 192.0.2.0/24 table {t}",
        f"ip rule del from 192.0.2.5/32 lookup {t}",
        f"ip rule add from 192.0.2.5/32 lookup {t} priority {satmux.VPN_RULE_PRIORITY}"]
    assert manager.installed("192.0.2.5", "198.51.100.7") == "office" and manager.installed("192.0.2.6", "198.51.100.7") is None
    manager.cmds.clear()
    manager.sync_sessions({"192.0.2.5": "phone"}, 0)
    assert manager.cmds == [], "an older snapshot is skipped"
    manager.select("phone", b'{"exit": null, "on": []}')
    manager.sync_sessions({"192.0.2.5": "phone"}, 2)
    assert manager.cmds == [f"ip rule del from 192.0.2.5/32 lookup {t}", f"ip route flush table {t}"]
    assert manager.installed("192.0.2.5", "198.51.100.7") is None


def make_server():
    args = satmux.build_parser().parse_args(["server", "--tun", "--tun-backend", "loopback", "--tun-net", "192.0.2.0/24",
                                             "--psk-hex", "00" * 32])
    return satmux.Server(args, satmux.Keyring("", "00" * 32))


@python_relay_only
def test_the_egress_policy_widens_only_for_installed_vpn_routes(manager):
    srv = make_server()
    srv.vpns = manager
    sent = []
    srv.tun_backend = types.SimpleNamespace(send=sent.append)
    s = satmux.TunSession(("phone", b"s" * 16), ipaddress.ip_address("192.0.2.5"))
    cc = types.SimpleNamespace(tun_session=s, key_name="phone", cid=1, session_key=s.key)

    def packet(dst):
        hdr = bytearray(20)
        hdr[0], hdr[2:4], hdr[8], hdr[9] = 0x45, (20).to_bytes(2, "big"), 64, 17
        hdr[12:16], hdr[16:20] = s.ip.packed, ipaddress.ip_address(dst).packed
        return bytes(hdr)

    srv.tun_from_client(cc, packet("198.51.100.7"))
    assert sent == [] and srv.metrics.c["tun_drops_policy"] == 1, "private: refused"
    manager.configure([relay_vpn("office", ["198.51.100.0/24"])])
    manager.select("phone", b'{"on": ["office"]}')
    srv.tun_from_client(cc, packet("198.51.100.7"))
    assert sent == [], "chosen but the routes are not installed yet: still refused"
    manager.sync_sessions({"192.0.2.5": "phone"}, 1)
    srv.tun_from_client(cc, packet("198.51.100.7"))
    srv.tun_from_client(cc, packet("203.0.113.200"))
    assert len(sent) == 1 and srv.metrics.c["tun_drops_policy"] == 3


@python_relay_only
def test_uapi_request():
    raw = relay_vpn("office", ["198.51.100.0/24"])
    raw["peer"].update(preshared_key=PSK, keepalive=21)
    wg = satmux.parse_vpn(raw)
    text = satmux.wg_uapi_set(wg, "198.51.100.7:51820")
    assert text.endswith("\n\n") and text.startswith("set=1\n")
    assert f"private_key={'01' * 32}" in text and f"public_key={'02' * 32}" in text and f"preshared_key={'03' * 32}" in text
    assert "endpoint=198.51.100.7:51820\npersistent_keepalive_interval=21\nreplace_allowed_ips=true\nallowed_ip=198.51.100.0/24" in text
    assert "jc=" not in text
    awg_conf = ctl.parse_wg_conf(AWG_CONF)
    awg = satmux.parse_vpn({"id": "away", "type": "amneziawg", "label": "Away", "devices": [],
                            "interface": {k: x for k, x in awg_conf["interface"].items() if x is not None},
                            "peer": {k: x for k, x in awg_conf["peer"].items() if x is not None}})
    text = satmux.wg_uapi_set(awg, "[2001:db8::7]:443")
    assert "\njc=4\njmin=40\njmax=70\ns1=15\ns2=68\nh1=1234567\nh2=2345678\nh3=3456789\nh4=4567890\npublic_key=" in text
    assert satmux.resolve_endpoint("198.51.100.7:51820") == "198.51.100.7:51820"
    assert satmux.resolve_endpoint("[2001:db8::7]:443") == "[2001:db8::7]:443"
    with pytest.raises(ValueError):
        satmux.parse_vpn(dict(relay_vpn("x", ["198.51.100.0/24"]), type="openvpn"))


@python_relay_only
def test_gateway_api_over_http(manager):
    """GET /vpn.json and POST /vpn/select on the tunnel gateway, the device known by its tunnel address."""
    srv = make_server()
    srv.vpns = manager
    manager.configure([relay_vpn("office", ["198.51.100.0/24"])])
    who = {"device": "phone"}
    srv.tunnel_device = lambda writer: who["device"]

    async def go():
        server = await asyncio.start_server(srv.handle_health, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]

        async def http(method, path, body=b""):
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(f"{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
            data = await r.read()
            w.close()
            head, _, rest = data.partition(b"\r\n\r\n")
            return head.split(b" ")[1].decode(), json.loads(rest)

        out = [await http("GET", "/vpn.json"), await http("POST", "/vpn/select", b'{"on":["office"]}'),
               await http("POST", "/vpn/select", b'{"exit":"office"}')]
        who["device"] = None
        out.append(await http("GET", "/vpn.json"))
        server.close()
        return out

    (c1, d1), (c2, d2), (c3, _), (c4, _) = asyncio.run(go())
    assert (c1, [v["id"] for v in d1["vpns"]], d1["on"]) == ("200", ["office"], [])
    assert (c2, d2["on"]) == ("200", ["office"])
    assert (c3, c4) == ("400", "403")


# ---------------------------------------------------------------- a real relay
def files_under(path, skip):
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if os.path.join(root, d) != skip]
        for f in files:
            yield os.path.join(root, f)


def wait_report(auth, vid, state, tries=40):
    for _ in range(tries):
        auth.push_home()
        got = ((auth.last_report or {}).get("vpns") or {}).get(vid)
        if (got or {}).get("state") == state:
            return got
        time.sleep(0.25)
    raise AssertionError(f"{vid}: {auth.last_report.get('vpns')}")


@pytest.fixture
def vpn_home(relay_factory, tmp_path):
    def make(*extra):
        auth = ctl.Authority(str(tmp_path / "data"), "home.example", regions=["nl"])
        pub = tmp_path / "admin.pub"
        pub.write_text(auth.public_key_pem())
        relay = relay_factory("--allow-cidr", "127.0.0.0/8", "--admin-pubkey", str(pub), "--admin-from", "127.0.0.0/8",
                              "--relay-name", "home.example", *extra, keys={"bootstrap": os.urandom(32)})
        auth.home_addr = f"127.0.0.1:{relay.port}"
        auth.add_device(label="Phone")
        return auth, relay
    return make


def test_a_relay_runs_the_vpn_in_memory_and_forgets_it(vpn_home, tmp_path):
    auth, relay = vpn_home("--tun", "--tun-backend", "loopback", "--vpn-backend", "test")
    v = auth.add_vpn("Office", WG_CONF, "home.example", ["phone"])
    got = wait_report(auth, v["id"], "up")
    assert got["handshake_age"] is not None and got["rx"] == 0
    secrets_ = [PRIV, PSK, base64.b64decode(PRIV).hex(), base64.b64decode(PSK).hex()]
    data_dir = str(tmp_path / "data")
    seen = list(files_under(str(tmp_path), data_dir))
    assert any(f.endswith(".serial") for f in seen), "the relay's own files are looked at"
    for f in seen:
        with open(f, "rb") as fh:
            content = fh.read()
        assert not any(s.encode() in content for s in secrets_), f"VPN key written to {f}"
    auth.remove_vpn(v["id"])
    for _ in range(40):
        auth.push_home()
        if auth.last_report["vpns"] == {}:
            break
        time.sleep(0.25)
    assert auth.last_report["vpns"] == {}
    log = relay.stop()
    assert "VPN Office up" in log and PRIV not in log and PSK not in log


def test_a_relay_without_packet_mode_says_so(vpn_home):
    auth, _ = vpn_home()
    v = auth.add_vpn("Office", WG_CONF, "home.example", ["phone"])
    assert wait_report(auth, v["id"], "error")["error"] == "packet mode is off on this server"


def test_a_vpn_push_with_a_bad_signature_is_ignored(vpn_home):
    auth, relay = vpn_home("--tun", "--tun-backend", "loopback", "--vpn-backend", "test")
    v = auth.add_vpn("Office", WG_CONF, "home.example", ["phone"])
    real = auth.signed_push
    auth.signed_push = lambda *a, **k: dict(real(*a, **k), vpns_sig="00" * 64)
    auth.push_home()
    time.sleep(0.5)
    auth.push_home()
    assert auth.last_report["vpns"] == {} and auth.last_push, "the keyring still applies"
    auth.signed_push = real
    wait_report(auth, v["id"], "up")


def test_the_gateway_answers_only_through_the_tunnel(vpn_home):
    _, relay = vpn_home("--tun", "--tun-backend", "loopback", "--vpn-backend", "test")
    for req in [urllib.request.Request(f"http://127.0.0.1:{relay.health}/vpn.json"),
                urllib.request.Request(f"http://127.0.0.1:{relay.health}/vpn/select", data=b'{"on":[]}', method="POST")]:
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req, timeout=3)
        assert e.value.code == 403 and json.loads(e.value.read()) == {"error": "only through the tunnel"}


# ---------------------------------------------------------------- the page
def test_console_vpn_api(console):  # noqa: F811
    url, auth, relay = console
    auth.add_device(label="Phone")
    code, body, _ = call(url, "/api/vpns/parse", {"conf": WG_CONF})
    assert code == 200 and json.loads(body)["endpoint"] == "198.51.100.7:51820" and PRIV not in body
    code, body, _ = call(url, "/api/vpns/parse", {"conf": "nope"})
    assert code == 400 and json.loads(body)["error"] == "Not a WireGuard profile."
    big = WG_CONF + "#" * 6000   # larger than other bodies, still taken
    code, body, _ = call(url, "/api/vpns", {"label": "Office", "conf": big, "server": "home.example", "devices": ["phone"]})
    assert code == 200, body
    vid = json.loads(body)["id"]
    code, body, _ = call(url, "/api/state")
    st = json.loads(body)
    assert PRIV not in body and PSK not in body, "the page never gets a key"
    x = st["vpns"][0]
    assert (x["label"], x["server_label"], x["devices"], x["exit"], x["type_name"]) == ("Office", "Home", ["phone"], False, "WireGuard")
    assert x["state"] in ("waiting", "unsupported", "failing", "connected", "connecting")
    for what, body_ in [("rename", {"label": "HQ"}), ("devices", {"devices": []}), ("on", {"on": False})]:
        code, body, _ = call(url, f"/api/vpns/{vid}/{what}", body_)
        assert code == 200, body
    x = json.loads(call(url, "/api/state")[1])["vpns"][0]
    assert (x["label"], x["devices"], x["on"], x["state"]) == ("HQ", [], False, "off")
    assert call(url, f"/api/vpns/{vid}/server", {"server": "nl.home.example"})[0] == 400
    assert call(url, f"/api/vpns/{vid}/remove", {})[0] == 200
    assert call(url, f"/api/vpns/{vid}/remove", {})[0] == 404


def test_page_states_for_servers_that_do_not_run_vpns(tmp_path):
    auth = ctl.Authority(str(tmp_path / "data"), "home.example")
    auth.add_device(label="Phone")
    con = ctl.Console(auth, None)
    vid = auth.add_vpn("Office", WG_CONF, "home.example", ["phone"])["id"]
    assert con.vpns()[0]["state"] == "waiting"
    auth.last_push, auth.last_report = time.time(), {"health": {}}
    assert con.vpns()[0]["state"] == "unsupported", "an older relay"
    auth.last_report = {"vpns": {vid: {"state": "error", "error": "amneziawg-go is not installed"}}}
    assert (con.vpns()[0]["state"], con.vpns()[0]["error"]) == ("failing", "amneziawg-go is not installed")
    auth.last_report = {"vpns": {vid: {"state": "up", "handshake_age": 30, "rx": 1, "tx": 2}}}
    assert (con.vpns()[0]["state"], con.vpns()[0]["handshake_age"]) == ("connected", 30)
    auth.last_error = "unreachable"
    assert con.vpns()[0]["state"] == "unreachable"
