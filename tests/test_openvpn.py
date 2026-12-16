"""OpenVPN profiles that run on your own servers: parsed and cleaned on the page, pushed (signed, the
config and its sign-in in memory only) to the server they run on, run there as an `openvpn` process.
The process is replaced by satmux.TestLink (or a fake) here; SATMUX_OVPN_TEST=1 runs a real one in a
container. With SATMUX_RELAY the real-relay tests run against the Rust relay (make test-rust-relay)."""
import json
import os
import shutil
import subprocess
import time

import pytest

import satmux
import satmuxctl as ctl
from test_authority import home  # noqa: F401  (fixture: authority + a real relay)
from test_console import call, console  # noqa: F401
from test_vpns import auth, files_under, manager, python_relay_only, relay_vpn, vpn_home, wait_report  # noqa: F401

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    """A throwaway CA and client certificate (EC P-256) and a tls-crypt key, made for these tests."""
    d = tmp_path_factory.mktemp("pki")

    def ssl(*args):
        subprocess.run(["openssl", *args], cwd=d, check=True, capture_output=True)
    ssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "ca.key",
        "-out", "ca.crt", "-days", "2", "-subj", "/CN=Test CA")
    ssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "client.key",
        "-out", "client.csr", "-subj", "/CN=client")
    ssl("x509", "-req", "-in", "client.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
        "-out", "client.crt", "-days", "2")
    static = "\n".join(os.urandom(16).hex() for _ in range(16))
    return {"ca": (d / "ca.crt").read_text().strip(), "cert": (d / "client.crt").read_text().strip(),
            "key": (d / "client.key").read_text().strip(),
            "tls": f"-----BEGIN OpenVPN Static key V1-----\n{static}\n-----END OpenVPN Static key V1-----"}


def profile(pki, extra="", login=True):
    return f"""# Office (exported)
client
dev tun
proto udp
remote vpn.example.com 1194
remote 203.0.113.9 443 tcp
resolv-retry infinite
nobind
persist-key
remote-cert-tls server
cipher AES-256-GCM
verb 3
{"auth-user-pass" if login else ""}
route 198.51.100.0 255.255.255.0
route 203.0.113.200 255.255.255.255 net_gateway
dhcp-option DNS 198.51.100.1
dhcp-option DOMAIN corp.example.com
block-outside-dns
{extra}
<ca>
{pki["ca"]}
</ca>
<cert>
{pki["cert"]}
</cert>
<key>
{pki["key"]}
</key>
key-direction 1
<tls-crypt>
{pki["tls"]}
</tls-crypt>
"""


# ---------------------------------------------------------------- the page: profiles
def test_openvpn_profile(pki):
    c = ctl.parse_vpn_conf(profile(pki))
    assert c["type"] == "openvpn"
    assert c["peer"] == {"endpoint": "vpn.example.com:1194", "proto": "udp", "allowed_ips": ["198.51.100.0/24"]}
    assert c["interface"] == {"dns": ["198.51.100.1"], "domains": ["corp.example.com"]}
    assert c["removed"] == [] and c["openvpn"]["login"] and c["openvpn"]["username"] is None
    cfg = c["openvpn"]["config"]
    for kept in ("client\n", "remote vpn.example.com 1194\n", "remote 203.0.113.9 443 tcp\n", "auth-user-pass\n",
                 "route 198.51.100.0 255.255.255.0\n", "key-direction 1\n", "<ca>\n", "</tls-crypt>\n", pki["key"]):
        assert kept in cfg, kept
    for gone in ("dev tun", "verb", "block-outside-dns", "# Office"):
        assert gone not in cfg, gone
    satmux.ovpn_check(cfg)   # the server takes what the page keeps
    p = ctl.vpn_preview(c)
    assert p == {"type": "openvpn", "type_name": "OpenVPN", "endpoint": "vpn.example.com:1194",
                 "addresses": ["198.51.100.0/24"], "dns": ["198.51.100.1"], "domains": ["corp.example.com"],
                 "exit": False, "proto": "udp", "set_by_server": False, "login": True, "has_login": False, "removed": []}
    assert pki["key"] not in json.dumps(p)


def test_redirect_gateway_is_an_exit_and_pushed_routes_are_set_by_the_server(pki):
    c = ctl.parse_vpn_conf(profile(pki, "redirect-gateway def1", login=False))
    assert ctl.vpn_is_exit(c) and c["peer"]["allowed_ips"] == ["198.51.100.0/24", "0.0.0.0/0"]
    bare = profile(pki, login=False).replace("route 198.51.100.0 255.255.255.0\n", "")
    p = ctl.vpn_preview(ctl.parse_vpn_conf(bare))
    assert (p["addresses"], p["exit"], p["set_by_server"], p["login"]) == ([], False, True, False)


def test_scripts_and_unknown_options_are_removed_and_named(pki):
    extra = "up /etc/openvpn/up.sh\ndown /etc/openvpn/down.sh\nscript-security 2\nplugin /usr/lib/x.so\n" \
            "--route-up \"/bin/sh -c 'id'\"\nsetenv opt up /bin/sh\niproute /bin/sh\nconfig /etc/passwd\n" \
            "management 0.0.0.0 7505\n<connection-x>\nremote x\n</connection-x>"
    c = ctl.parse_vpn_conf(profile(pki, extra))
    assert c["removed"] == ["up", "down", "script-security", "plugin", "route-up", "setenv", "iproute", "config",
                            "management", "connection-x"]
    cfg = c["openvpn"]["config"]
    assert not any(w in cfg for w in ("/bin/sh", "up.sh", "x.so", "script-security", "/etc/passwd", "management "))
    assert ctl.vpn_preview(c)["removed"] == c["removed"]


@pytest.mark.parametrize("change,error", [
    (lambda t: t.replace("dev tun", "dev tap0"), "TAP profiles are not supported."),
    (lambda t: t + "dev-type tap\n", "TAP profiles are not supported."),
    (lambda t: t.replace("<ca>", "ca ca.crt\n<x>").replace("</ca>", "</x>"), "Certificates must be inside the profile."),
    (lambda t: t + "tls-auth ta.key 1\n", "Certificates must be inside the profile."),
    (lambda t: t.replace("<ca>", "<x>").replace("</ca>", "</x>"), "Profile has no CA certificate."),
    (lambda t: t.replace("BEGIN PRIVATE KEY", "BEGIN ENCRYPTED PRIVATE KEY"), "Encrypted keys are not supported."),
    (lambda t: t.replace("remote vpn.example.com 1194\nremote 203.0.113.9 443 tcp\n", ""), "Profile has no server."),
    (lambda t: t.replace("remote vpn.example.com 1194", "remote vpn.example.com 99999"), "Server not valid."),
    (lambda t: t.replace("client\n", ""), "Not an OpenVPN client profile."),
    (lambda t: t + "secret static.key\n", "Static key profiles are not supported."),
    (lambda t: t + "<connection>\nremote x\n</connection>\n", "Connection blocks are not supported."),
    (lambda t: t.replace("</key>", ""), "Profile not valid."),
    (lambda t: t + 'remote "vpn.example.com\n', "Profile not valid."),
    (lambda t: t + "#" * 33000, "File is too large."),
])
def test_openvpn_profile_errors(pki, change, error):
    with pytest.raises(ctl.CloudError, match=error):
        ctl.parse_vpn_conf(change(profile(pki)))


def test_a_sign_in_inside_the_profile_is_kept_apart(pki):
    c = ctl.parse_vpn_conf(profile(pki, '<auth-user-pass>\nalice\npa ss"word\n</auth-user-pass>'))
    assert (c["openvpn"]["username"], c["openvpn"]["password"]) == ("alice", 'pa ss"word')
    assert "alice" not in c["openvpn"]["config"] and "<auth-user-pass>" not in c["openvpn"]["config"]
    assert ctl.vpn_preview(c)["has_login"] and "alice" not in json.dumps(ctl.vpn_preview(c))


def test_words_and_quotes():
    assert ctl.ovpn_words('remote "vpn.example.com" 1194') == ["remote", "vpn.example.com", "1194"]
    assert ctl.ovpn_words(r'x "a \"b\" c" \\d ' + "'e f'") == ["x", 'a "b" c', "\\d", "e f"]
    assert ctl.ovpn_quote('a "b"') == '"a \\"b\\""' and ctl.ovpn_quote("AES-256-GCM:CHACHA20") == "AES-256-GCM:CHACHA20"
    assert satmux.ovpn_mgmt_quote('pa ss"wo\\rd') == '"pa ss\\"wo\\\\rd"'


@pytest.mark.parametrize("config", [
    "client\nup /bin/sh\n", "client\n\"up\" /bin/sh\n", "client\n--up /bin/sh\n", "client\nUP x\n",
    "client\nauth-user-pass /etc/shadow\n", "client\nca /etc/ssl/ca.pem\n", "client\n<up>\nx\n</up>\n",
    "client\n<ca>\nx\n", "client\n<ca>\n<key>\n</ca>\n", "client\ndev tap\n", "", "x" * 40000,
])
def test_the_server_refuses_anything_off_the_list(config):
    with pytest.raises(ValueError):
        satmux.ovpn_check(config)


# ---------------------------------------------------------------- the page: storing and pushing
def test_sign_in_is_asked_for_stored_and_pushed_only_to_its_server(auth, pki, tmp_path):  # noqa: F811
    with pytest.raises(ctl.CloudError, match="Enter a username and password."):
        auth.add_vpn("Office", profile(pki), "vpn.example.com", ["phone"])
    with pytest.raises(ctl.CloudError, match="Username not valid."):
        auth.add_vpn("Office", profile(pki), "vpn.example.com", ["phone"], "al\nice", "x")
    v = auth.add_vpn("Office", profile(pki), "vpn.example.com", ["phone"], "alice", "s3cret")
    auth.add_vpn("Plain", profile(pki, login=False), "cabin.vpn.example.com", ["phone"])
    assert oct(os.stat(os.path.join(auth.dir, "vpns.json")).st_mode & 0o777) == "0o600"
    home_vpns = auth.vpns_for("vpn.example.com")
    assert [x["id"] for x in home_vpns] == [v["id"]]
    o = home_vpns[0]["openvpn"]
    assert (o["username"], o["password"]) == ("alice", "s3cret") and "<key>" in o["config"]
    assert home_vpns[0]["peer"] == {"endpoint": "vpn.example.com:1194", "proto": "udp", "allowed_ips": ["198.51.100.0/24"]}
    cabin = auth.vpns_for("cabin.vpn.example.com")
    assert set(cabin[0]["openvpn"]) == {"config"}, "no sign-in: none sent"
    assert "s3cret" not in json.dumps(cabin)
    doc = auth.signed_push("vpn.example.com", auth.keyring_for("vpn.example.com"), vpns=home_vpns)
    pub = tmp_path / "admin.pub"
    pub.write_text(auth.public_key_pem())
    assert satmux.ed25519_verify(str(pub), satmux.vpns_push_message(doc), bytes.fromhex(doc["vpns_sig"]))
    forged = dict(doc, vpns=[dict(home_vpns[0], openvpn=dict(o, config=o["config"] + "up /bin/sh\n"))])
    assert not satmux.ed25519_verify(str(pub), satmux.vpns_push_message(forged), bytes.fromhex(doc["vpns_sig"]))
    got = satmux.parse_vpn(home_vpns[0])
    assert got["openvpn"] == {"config": o["config"], "username": "alice", "password": "s3cret"}
    assert auth.set_vpn_login(v["id"], {"username": "bob", "password": "n3w"})
    assert auth.vpns_for("vpn.example.com")[0]["openvpn"]["username"] == "bob"
    plain = auth.vpns()[1]["id"]
    with pytest.raises(ctl.CloudError, match="This VPN has no sign-in."):
        auth.set_vpn_login(plain, {"username": "bob", "password": "x"})


def test_routes_the_server_reports_reach_the_page_and_the_devices(auth, pki):  # noqa: F811
    auth._save("home.json", {"pin": "ab" * 32})
    bare = profile(pki, login=False).replace("route 198.51.100.0 255.255.255.0\n", "")
    v = auth.add_vpn("Office", bare, "vpn.example.com", ["phone"])
    con = ctl.Console(auth, None)
    x = con.vpns()[0]
    assert (x["addresses"], x["set_by_server"], x["exit"]) == ([], True, False)
    assert ctl.parse_vpn_params(auth.profile("phone"))[0]["cidrs"] == []
    auth.last_push = time.time()
    auth.last_report = {"vpns": {v["id"]: {"state": "up", "handshake_age": 12, "rx": 5, "tx": 6,
                                           "routes": ["203.0.113.0/25", "0.0.0.0/0", "nope"], "dns": ["203.0.113.1", "x"],
                                           "domains": ["corp.example.com"]}}}
    x = con.vpns()[0]
    assert (x["state"], x["addresses"], x["exit"], x["dns"], x["domains"]) == (
        "connected", ["203.0.113.0/25", "0.0.0.0/0"], True, ["198.51.100.1", "203.0.113.1"], ["corp.example.com"])
    assert x["set_by_server"] is False
    assert ctl.parse_vpn_params(auth.profile("phone"))[0] == {
        "server": "vpn.example.com", "id": v["id"], "label": "Office", "exit": True, "cidrs": ["203.0.113.0/25", "0.0.0.0/0"]}
    assert auth.vpns_for("vpn.example.com")[0]["peer"]["allowed_ips"] == [], "the push stays the profile alone"


def test_console_openvpn_api(console, pki):  # noqa: F811
    url, auth, relay = console  # noqa: F811
    auth.add_device(label="Phone")
    code, body, _ = call(url, "/api/vpns/parse", {"conf": profile(pki, "up /bin/sh")})
    p = json.loads(body)
    assert code == 200 and (p["type_name"], p["login"], p["has_login"], p["removed"]) == ("OpenVPN", True, False, ["up"])
    assert pki["key"] not in body
    code, body, _ = call(url, "/api/vpns", {"label": "Office", "conf": profile(pki), "server": "home.example", "devices": ["phone"]})
    assert code == 400 and json.loads(body)["error"] == "Enter a username and password."
    code, body, _ = call(url, "/api/vpns", {"label": "Office", "conf": profile(pki), "server": "home.example",
                                            "devices": ["phone"], "username": "alice", "password": "s3cret"})
    assert code == 200, body
    vid = json.loads(body)["id"]
    code, body, _ = call(url, "/api/state")
    assert "s3cret" not in body and "alice" not in body and pki["key"] not in body, "the page never gets a sign-in or key"
    x = json.loads(body)["vpns"][0]
    assert (x["type_name"], x["login"], x["has_login"]) == ("OpenVPN", True, True)
    code, body, _ = call(url, f"/api/vpns/{vid}/login", {"login": {"username": "bob", "password": "n3w"}})
    assert code == 200 and "n3w" not in body
    assert call(url, f"/api/vpns/{vid}/login", {"login": {"username": "bob"}})[0] == 400


# ---------------------------------------------------------------- relay: an OpenVPN VPN
def relay_ovpn(vid, cidrs=(), devices=("phone",), label=None, pushes=(), username=None, password=None):
    config = "client\nremote vpn.example.com 1194\nauth-user-pass\n" + "".join(f"#satmux-test-push {p}\n" for p in pushes) \
        + "<ca>\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n</ca>\n"
    o = {"config": config}
    if username:
        o.update(username=username, password=password)
    return {"id": vid, "label": label or vid, "type": "openvpn", "devices": list(devices),
            "interface": {"dns": ["198.51.100.1"], "domains": []},
            "peer": {"endpoint": "vpn.example.com:1194", "proto": "udp", "allowed_ips": list(cidrs)}, "openvpn": o}


@python_relay_only
def test_relay_parses_an_openvpn_entry():
    v = satmux.parse_vpn(relay_ovpn("office", ["198.51.100.0/24"], username="alice", password="s3cret"))
    assert v["openvpn"]["username"] == "alice" and v["peer"]["allowed_ips"] == ["198.51.100.0/24"]
    assert not satmux.vpn_is_exit(v) and satmux.vpn_cidrs(v) == [satmux.ipaddress.ip_network("198.51.100.0/24")]
    for bad in [dict(relay_ovpn("x"), openvpn={"config": "client\nup /bin/sh\n"}), dict(relay_ovpn("x"), openvpn=None),
                dict(relay_ovpn("x"), openvpn={"config": "client\n", "password": "a\nb"}),
                dict(relay_ovpn("x"), peer={"endpoint": "vpn.example.com", "allowed_ips": []})]:
        with pytest.raises((ValueError, TypeError)):
            satmux.parse_vpn(bad)


class FakeOvpnLink:
    """Like OpenVpnLink once connected: `pushed` is what its server pushed, `ready` its interface."""
    made = []

    def __init__(self, v, ifname):
        self.v, self.ifname, self.state, self.pushed, self.ready = v, ifname, "down", None, False
        FakeOvpnLink.made.append(self)

    def up(self):
        self.state = "up"

    def status(self):
        return {"state": "up" if self.ready else "connecting", "handshake": int(time.time()) - 7 if self.ready else None,
                "rx": 1, "tx": 2, "pushed": self.pushed, "ready": self.ready}

    def down(self):
        self.state = "down"


@python_relay_only
def test_pushed_routes_become_reaches_and_routes_wait_for_the_interface():
    FakeOvpnLink.made = []
    cmds = []
    m = satmux.VpnManager(FakeOvpnLink, lambda c: cmds.append(" ".join(c)) or 0, satmux.ipaddress.ip_network("192.0.2.0/24"))
    assert m.configure([relay_ovpn("office", ["198.51.100.0/24"])])
    link = m.links["office"]
    st = m.status()["office"]
    assert st == {"state": "connecting", "handshake_age": None, "rx": 1, "tx": 2}
    assert m.select("phone", b'{"on": ["office"]}')[0] == "200 OK"
    m.take_changed()
    m.sync_sessions({"192.0.2.5": "phone"}, 1)
    t = str(satmux.VPN_TABLE_BASE + 5)
    assert f"ip route replace blackhole 198.51.100.0/24 table {t} metric 4096" in cmds
    assert not any(" dev smxvoffice " in c for c in cmds), "no interface yet: dropped, never out the usual way"
    assert m.installed("192.0.2.5", "198.51.100.7") == "office"
    # it connects: the server pushed a range and the gateway
    link.pushed, link.ready = satmux.ovpn_pushed({"route_network_1": "203.0.113.0", "route_netmask_1": "255.255.255.128",
                                                  "route_gateway_1": "203.0.113.129", "route_network_2": "203.0.113.0",
                                                  "route_netmask_2": "255.255.255.0", "route_gateway_2": "192.0.2.254",
                                                  "route_net_gateway": "192.0.2.254",
                                                  "foreign_option_1": "dhcp-option DNS 203.0.113.129",
                                                  "foreign_option_2": "dhcp-option DOMAIN corp.example.com"}, True), True
    st = m.status()["office"]
    assert (st["state"], st["handshake_age"], st["routes"], st["dns"], st["domains"]) == (
        "up", 7, ["203.0.113.0/25", "0.0.0.0/0"], ["203.0.113.129"], ["corp.example.com"])
    assert m.take_changed() and not m.take_changed()
    cmds.clear()
    m.sync_sessions({"192.0.2.5": "phone"}, 2)
    assert cmds[:7] == [f"ip route flush table {t}",
                        f"ip route replace blackhole 203.0.113.0/25 table {t} metric 4096",
                        f"ip route replace 203.0.113.0/25 dev smxvoffice table {t}",
                        f"ip route replace blackhole 198.51.100.0/24 table {t} metric 4096",
                        f"ip route replace 198.51.100.0/24 dev smxvoffice table {t}",
                        f"ip route replace blackhole 0.0.0.0/0 table {t} metric 4096",
                        f"ip route replace 0.0.0.0/0 dev smxvoffice table {t}"]
    doc = m.device_doc("phone")
    assert doc["vpns"][0]["cidrs"] == ["198.51.100.0/24", "203.0.113.0/25", "0.0.0.0/0"] and doc["vpns"][0]["exit"]
    assert doc["vpns"][0]["dns"] == ["198.51.100.1", "203.0.113.129"] and doc["vpns"][0]["state"] == "up"
    assert m.report()["office"]["routes"] == ["203.0.113.0/25", "0.0.0.0/0"]
    # a new label keeps the tunnel and what it learned; a new config starts over
    assert m.configure([relay_ovpn("office", ["198.51.100.0/24"], label="HQ")])
    assert m.links["office"] is link and satmux.vpn_is_exit(m.vpns["office"])
    assert m.configure([relay_ovpn("office", ["198.51.100.0/24"], username="alice", password="x")])
    assert link.state == "down" and "learned" not in m.vpns["office"]


def test_management_lines():
    v = satmux.parse_vpn(relay_ovpn("office", username="alice", password='pa ss"word'))
    link = satmux.OpenVpnLink.__new__(satmux.OpenVpnLink)
    link.v, link.ifname, link.proc, link.dir = v, "smxvoffice", None, None
    link.lock = satmux.threading.Lock()
    link.state, link.connected_at, link.rx, link.tx = "connecting", None, 0, 0
    link.error, link.ready, link.pushed, link.redirect = None, False, None, False
    sent = []
    link.sock = type("S", (), {"sendall": lambda self, b: sent.append(b.decode())})()
    env = None
    lines = [">HOLD:Waiting for hold release:0", ">PASSWORD:Need 'Auth' username/password",
             ">STATE:1797233979,GET_CONFIG,,,,,,",
             ">LOG:1797233979,,PUSH: Received control message: "
             "'PUSH_REPLY,route 203.0.113.0 255.255.255.128,redirect-gateway def1,ifconfig 198.51.100.2 255.255.255.0'",
             ">UPDOWN:UP", ">UPDOWN:ENV,route_network_1=203.0.113.0", ">UPDOWN:ENV,route_netmask_1=255.255.255.128",
             ">UPDOWN:ENV,route_gateway_1=198.51.100.1", ">UPDOWN:ENV,route_net_gateway=192.0.2.1",
             ">UPDOWN:ENV,foreign_option_1=dhcp-option DNS 198.51.100.1", ">UPDOWN:ENV,END",
             ">STATE:1797233980,CONNECTED,SUCCESS,198.51.100.2,203.0.113.9,1194,,", ">BYTECOUNT:2304,2339"]
    for line in lines:
        env = link.line(line, env)
    assert sent == ["hold release\n", 'username "Auth" "alice"\npassword "Auth" "pa ss\\"word"\n']
    assert (link.state, link.connected_at, link.rx, link.tx, link.ready) == ("up", 1797233980, 2304, 2339, True)
    assert link.pushed == {"routes": ["203.0.113.0/25", "0.0.0.0/0"], "dns": ["198.51.100.1"], "domains": []}
    link.line(">STATE:1797233990,RECONNECTING,ping-restart,,,,,", None)
    assert (link.state, link.connected_at, link.ready) == ("connecting", None, True), "persist-tun: the interface stays"
    link.line(">PASSWORD:Verification Failed: 'Auth'", None)
    assert link.error == "Username or password not accepted."
    link.v = satmux.parse_vpn(relay_ovpn("office"))
    sent.clear()
    link.line(">PASSWORD:Need 'Auth' username/password", None)
    assert link.error == "Username and password needed." and sent == ["signal SIGTERM\n"]


def test_missing_openvpn_is_named():
    with pytest.raises(RuntimeError, match="openvpn is not installed"):
        satmux.OpenVpnLink(satmux.parse_vpn(relay_ovpn("office")), "smxvoffice", "/nonexistent/openvpn")


# ---------------------------------------------------------------- a real relay (test backend)
def test_a_relay_runs_an_openvpn_vpn_in_memory_and_reports_its_routes(vpn_home, pki, tmp_path):  # noqa: F811
    auth, relay = vpn_home("--tun", "--tun-backend", "loopback", "--vpn-backend", "test")  # noqa: F811
    bare = profile(pki).replace("route 198.51.100.0 255.255.255.0\n", "")
    v = auth.add_vpn("Office", bare, "home.example", ["phone"], "alice", "s3cret-pa55")
    doc = auth._load("vpns.json", {})   # the test backend reports these comments as pushed
    doc["vpns"][0]["conf"]["openvpn"]["config"] += "#satmux-test-push route 203.0.113.0 255.255.255.128\n" \
                                                   "#satmux-test-push dhcp-option DNS 203.0.113.1\n"
    auth._save("vpns.json", doc)
    got = wait_report(auth, v["id"], "up")
    for _ in range(40):
        if got.get("routes"):
            break
        time.sleep(0.25)
        auth.push_home()
        got = auth.last_report["vpns"][v["id"]]
    assert got["routes"] == ["203.0.113.0/25"] and got["dns"] == ["203.0.113.1"]
    assert ctl.Console(auth, None).vpns()[0]["addresses"] == ["203.0.113.0/25"]
    secrets_ = ["s3cret-pa55", pki["key"].splitlines()[1]]
    data_dir = str(tmp_path / "data")
    for f in files_under(str(tmp_path), data_dir):
        with open(f, "rb") as fh:
            content = fh.read()
        assert not any(s.encode() in content for s in secrets_), f"VPN sign-in or key written to {f}"
    log = relay.stop()
    assert "VPN Office up" in log and "s3cret-pa55" not in log


# ---------------------------------------------------------------- a real openvpn (opt-in)
OVPN_IMAGE = "satmux-ovpn-test:dev"
OVPN_DOCKERFILE = """FROM debian:bookworm-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends openvpn openssl iproute2 python3 >/dev/null \\
 && rm -rf /var/lib/apt/lists/*
"""


def rust_test_binary():
    """The Rust relay's unit test binary (cargo test --no-run), when there is one."""
    found = [os.path.join(root, f) for root, _, files in os.walk(os.path.join(REPO, "rust", "target", "debug"))
             for f in files if f.startswith("satmux_relay-") and "." not in f]
    found = [f for f in found if os.access(f, os.X_OK)]
    return max(found, key=os.path.getmtime) if found else None


@pytest.mark.skipif(not os.environ.get("SATMUX_OVPN_TEST"), reason="SATMUX_OVPN_TEST=1: a real openvpn in a container")
def test_real_openvpn_in_a_container():
    """A throwaway OpenVPN server and the relay's OpenVpnLink (satmux.py, and the Rust one when its
    test binary is built) in one container: config through a pipe, sign-in over the management socket,
    pushed routes and DNS reported, no route or file left behind."""
    if not shutil.which("docker"):
        pytest.skip("no docker")
    subprocess.run(["docker", "build", "-q", "-t", OVPN_IMAGE, "-"], input=OVPN_DOCKERFILE.encode(), check=True,
                   capture_output=True)
    cmd = ["docker", "run", "--rm", "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun", "-v", f"{REPO}:/src:ro"]
    rust = rust_test_binary()
    if rust:
        cmd += ["-v", f"{rust}:/rust-tests:ro", "-e", "SATMUX_RUST_TESTS=/rust-tests"]
    r = subprocess.run(cmd + [OVPN_IMAGE, "python3", "/src/tests/ovpn_real.py"], capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-4000:]
    assert "python: ok" in r.stdout
    if rust:
        assert "rust: ok" in r.stdout, r.stdout[-4000:]
