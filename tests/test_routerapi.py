"""Router web app API (router/openwrt/satmux/files/usr/share/satmux/routerapi.py) against a fake router.
SATMUX_ROUTERAPI=path/to/satmux-routerapi runs the same tests against the Rust one (rust/satmux-routerapi)."""
import importlib.util
import json
import os
import pathlib
import re
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("routerapi", ROOT / "router/openwrt/satmux/files/usr/share/satmux/routerapi.py")
api = importlib.util.module_from_spec(spec)
spec.loader.exec_module(api)
pyapi = api
SHARED = pyapi.SHARED_NET.rsplit(".", 1)[0]   # the -home network's fixed subnet (a product default)
RUST = bool(os.environ.get("SATMUX_ROUTERAPI"))
if RUST:
    import routerapi_rust
    api = routerapi_rust.load(api, os.environ["SATMUX_ROUTERAPI"])
python_only = pytest.mark.skipif(RUST, reason="the speed test is still routerapi.py")


class FakeSys(api.Sys):
    """uci as a dict of "config.section(.option)" -> value, files in memory, canned command output."""

    def __init__(self, uci=None, files=None, cmds=None, now=1_800_000_000.0):
        self.u = dict(uci or {})
        self.files = dict(files or {})
        self.cmds = dict(cmds or {})
        self.ran, self.spawned = [], []
        self.t = now

    def now(self):
        return self.t

    def read(self, path, default=None):
        return self.files.get(path, default)

    def write(self, path, text, mode=0o644):
        self.files[path] = text

    def spawn(self, args):
        self.spawned.append(args)

    def run(self, args, input=None, timeout=20):
        self.ran.append(args)
        key = " ".join(args)
        for k, v in self.cmds.items():
            if key.startswith(k):
                return v
        return (1, "")

    def uci(self, *args):
        op = args[0]
        if op == "get":
            return self.u.get(args[1])
        if op == "set":
            k, _, v = args[1].partition("=")
            self.u[k] = v
            return ""
        if op == "delete":
            for k in [k for k in self.u if k == args[1] or k.startswith(args[1] + ".")]:
                del self.u[k]
            return ""
        if op in ("commit", "add_list", "del_list"):
            self.lists = getattr(self, "lists", []) + [args]
            return ""
        return None

    def uci_show(self, config):
        out = {}
        for k, v in self.u.items():
            parts = k.split(".")
            if parts[0] != config:
                continue
            sec = out.setdefault(".".join(parts[:2]), {})
            if len(parts) == 2:
                sec[".type"] = v
            else:
                sec[parts[2]] = v
        return out


def router(**kw):
    base = {pyapi.LAN_IP: "192.0.2.1", pyapi.DHCP_START: "100", pyapi.DHCP_LIMIT: "150",
            "wireless.radio0": "wifi-device", "wireless.radio1": "wifi-device",
            "wireless.default_radio0": "wifi-iface", "wireless.default_radio0.mode": "ap",
            "wireless.default_radio0.key": "h4Kp9xRt2w", "wireless.default_radio0.ssid": "GL-MG1300-a1b"}
    base.update(kw.pop("uci", {}))
    files = {"/proc/gl-hw-info/device_sn": "MG13A2K07Q3D\n", "/usr/share/satmux/VERSION": "0.8.0\n"}
    files.update(kw.pop("files", {}))
    fs = FakeSys(uci=base, files=files, cmds=kw.pop("cmds", {}))
    return api.Router(fs), fs


def done(r, fs, pw="router-pass-1"):
    """A router that finished setup, and a signed-in session."""
    r.set_password(pw)
    fs.u["satmux.main.setup_step"] = "4"
    return r.new_session()


def call(r, method, path, body=None, remote="192.0.2.23", session=None, token=None, query=None, raw=None):
    env = {"REQUEST_METHOD": method, "PATH_INFO": "/" + path, "REMOTE_ADDR": remote}
    if query:
        env["QUERY_STRING"] = query
    if session:
        env["HTTP_COOKIE"] = f"satmux_session={session}"
    if token:
        env["HTTP_X_SATMUX_TOKEN"] = token
    status, headers, out = api.handle(env, raw if raw is not None else json.dumps(body) if body is not None else "", router=r)
    return status, headers, json.loads(out) if headers["Content-Type"].startswith("application/json") else out


# ---------------------------------------------------------------- first setup
def test_fresh_router_offers_setup_with_serial_names_and_label_password():
    r, fs = router()
    st = r.state()
    assert st["setup"]["step"] == 1
    assert st["setup"]["default_home"] == "satmux-7Q3D"
    assert st["setup"]["default_home_pass"] == "h4Kp9xRt2w"
    assert "default_shared" not in st["setup"]
    # no home connection yet: no -home network
    assert st["networks"]["shared"] == {"ssid": "satmux-7Q3D-home", "available": False, "enabled": False, "exit": "home",
                                        "custom_name": False}
    assert st["exits"] == [{"id": "home", "name": "Home"}] and st["airplane"] is False and st["reach"] == "ok"


def test_name_falls_back_to_the_mac_without_a_serial():
    r, fs = router(files={"/proc/gl-hw-info/device_sn": "", "/sys/class/net/eth0/address": "94:83:c4:12:ab:cd\n"})
    assert r.suffix() == "ABCD"


def test_setup_wifi_creates_our_networks_and_turns_off_the_stock_ones():
    r, fs = router()
    r.act("setup_wifi", {"home_ssid": "satmux-7Q3D", "home_pass": "h4Kp9xRt2w", "router_pass": "router-pass-1"})
    u = fs.u
    assert u["wireless.default_radio0.disabled"] == "1"
    for radio in ("radio0", "radio1"):
        assert u[f"wireless.satmux_home_{radio}.ssid"] == "satmux-7Q3D"
        assert u[f"wireless.satmux_home_{radio}.network"] == "lan"
        # the -home network: named after the main one, its own password, off until there is a home connection
        assert u[f"wireless.satmux_shared_{radio}.ssid"] == "satmux-7Q3D-home"
        assert u[f"wireless.satmux_shared_{radio}.network"] == "shared"
        assert re.fullmatch(r"[a-z2-9]{4}-[a-z2-9]{4}-[a-z2-9]{4}", u[f"wireless.satmux_shared_{radio}.key"])
        assert u[f"wireless.satmux_shared_{radio}.disabled"] == "1"
    # no uplink yet: our networks on the 5 GHz radio only, at low power
    assert u["wireless.satmux_home_radio1.disabled"] == "0" and u["wireless.satmux_home_radio0.disabled"] == "1"
    assert u["wireless.radio1.txpower"] == str(api.AP_TXPOWER) and u["satmux.main.shared_wifi"] == "0"
    assert u["satmux.shared.exit"] == "home"
    assert u["network.shared.ipaddr"] == pyapi.SHARED_NET
    # one bridge for the -home network's 2.4 and 5 GHz access points, its own zone: internet only
    assert u["network.shared.device"] == "br-shared" and u["network.satmux_br_shared.type"] == "bridge"
    assert u["firewall.satmux_shared_wan.dest"] == "wan" and u["firewall.satmux_shared.forward"] == "REJECT"
    assert "firewall.satmux_shared_lan" not in u and u["firewall.satmux_shared.input"] == "REJECT"
    # its TCP goes to satmux on the router: the main client (18082) and its own (18083)
    assert u["firewall.satmux_shared_tcp.dest_port"] == "18082 18083" and u["firewall.satmux_shared_tcp.target"] == "ACCEPT"
    assert u["satmux.main.setup_step"] == "2"
    assert u["satmux.main.label_key"] == "h4Kp9xRt2w"
    assert ["passwd", "root"] in fs.ran
    assert r.password_ok("router-pass-1") and not r.password_ok("nope")


def test_setup_names_one_network():
    r, fs = router()
    r.act("setup_wifi", {"home_ssid": "Home", "home_pass": "12345678", "shared": True, "shared_ssid": "Guests",
                         "router_pass": "router-pass-1"})
    assert fs.u["wireless.satmux_shared_radio0.disabled"] == "1" and fs.u["wireless.satmux_shared_radio0.ssid"] == "Home-home"


@pytest.mark.parametrize("body, err", [
    ({"home_ssid": "", "home_pass": "12345678", "router_pass": "router-pass-1"}, "Enter a name."),
    ({"home_ssid": "Home", "home_pass": "short", "router_pass": "router-pass-1"}, "At least 8 characters."),
    ({"home_ssid": "x" * 28, "home_pass": "12345678", "router_pass": "router-pass-1"}, "Name too long."),
    ({"home_ssid": "x" * 33, "home_pass": "12345678", "router_pass": "router-pass-1"}, "Name too long."),
])
def test_setup_wifi_rejects_bad_input(body, err):
    r, fs = router()
    with pytest.raises(api.ApiError, match=err):
        r.act("setup_wifi", body)


def test_profile_is_saved_private_and_moves_setup_on():
    r, fs = router(uci={"satmux.main.setup_step": "2"})
    r.act("profile", {"link": "satmux://v1/eyJyZWxheSI6ImV4YW1wbGUifQ"})
    assert fs.files[api.PROFILE].startswith("satmux://v1/")
    assert fs.u["satmux.main.setup_step"] == "3"
    assert ["/etc/init.d/satmux", "restart"] in fs.spawned
    with pytest.raises(api.ApiError, match="Not a satmux link."):
        r.act("profile", {"link": "https://example.com"})


# ---------------------------------------------------------------- access
def test_setup_is_open_until_a_password_exists_then_needs_a_session():
    r, fs = router()
    status, _, doc = call(r, "GET", "state")
    assert status == 200 and doc["setup"]["step"] == 1
    session = done(r, fs)
    status, _, doc = call(r, "GET", "state")
    assert doc == {"signin": True}
    status, _, doc = call(r, "GET", "state", session=session)
    assert status == 200 and doc["token"] == r.csrf(session)


def test_changes_need_the_page_token():
    r, fs = router()
    session = done(r, fs)
    status, _, doc = call(r, "POST", "mode", {"mode": "off"}, session=session)
    assert status == 403
    status, _, doc = call(r, "POST", "mode", {"mode": "off"}, session=session, token=r.csrf(session))
    assert status == 200 and fs.u["satmux.main.mode"] == "off"
    # Stealth Mode is gone: the side switch is Airplane Mode
    status, _, doc = call(r, "POST", "mode", {"mode": "stealth"}, session=session, token=r.csrf(session))
    assert status == 400 and doc["error"] == "Unknown mode."


def test_home_network_cannot_open_the_router_page():
    r, fs = router()
    status, _, doc = call(r, "GET", "state", remote=f"{SHARED}.12")
    assert status == 403
    status, _, doc = call(r, "POST", "signin", {"password": "x"}, remote=f"{SHARED}.12")
    assert status == 403


def test_sign_in_sets_a_session_cookie(monkeypatch):
    monkeypatch.setattr(api.time, "sleep", lambda s: None)
    r, fs = router()
    done(r, fs)
    status, _, doc = call(r, "POST", "signin", {"password": "wrong-pass"})
    assert status == 403 and doc["error"] == "Wrong password."
    status, headers, doc = call(r, "POST", "signin", {"password": "router-pass-1"})
    assert status == 200 and "HttpOnly" in headers["Set-Cookie"] and "SameSite=Strict" in headers["Set-Cookie"]


# ---------------------------------------------------------------- devices
LEASES = ("1800003600 a4:83:e7:12:4f:01 192.0.2.23 iPhone *\n"
          "1800003600 f0:18:98:3a:c2:11 192.0.2.31 MacBook-Pro *\n"
          f"1800003600 18:65:90:c3:7d:44 {SHARED}.12 work-laptop *\n")
NEIGH = json.dumps([{"dst": "192.0.2.23", "lladdr": "a4:83:e7:12:4f:01", "state": ["REACHABLE"]},
                    {"dst": f"{SHARED}.12", "lladdr": "18:65:90:c3:7d:44", "state": ["STALE"]}])


def nft_set(name, elems):
    elem = [{"elem": {"val": ip, "counter": {"packets": 1, "bytes": b}}} for ip, b in elems]
    return json.dumps({"nftables": [{"set": {"name": name, "elem": elem}}]})


def test_devices_from_leases_and_neighbours_with_rates_and_today():
    up, down = "nft -j list set inet satmux_acct up", "nft -j list set inet satmux_acct down"
    r, fs = router(files={api.LEASES: LEASES}, cmds={"ip -j neigh": (0, NEIGH), up: (0, nft_set("up", [("192.0.2.23", 1000)])),
                                                     down: (0, nft_set("down", [("192.0.2.23", 5000)]))})
    r.devices()                      # first sample
    fs.t += 2
    fs.cmds[up] = (0, nft_set("up", [("192.0.2.23", 3000)]))
    fs.cmds[down] = (0, nft_set("down", [("192.0.2.23", 105000)]))
    devs = {d["mac"]: d for d in r.devices()}
    ip = devs["a4:83:e7:12:4f:01"]
    assert ip["online"] and ip["network"] == "home" and ip["kind"] == "phone"
    assert ip["rx_rate"] == 400000 and ip["tx_rate"] == 8000       # bits per second over 2 s
    assert ip["today_rx"] == 105000 and ip["today_tx"] == 3000
    mac = devs["f0:18:98:3a:c2:11"]
    assert not mac["online"] and mac["kind"] == "laptop" and mac["ip"] == ""
    assert devs["18:65:90:c3:7d:44"]["network"] == "shared"


def test_counter_reset_does_not_go_negative():
    r, fs = router()
    ip_mac = {"192.0.2.23": "a4:83:e7:12:4f:01"}
    r.sample_traffic({"192.0.2.23": [5000, 9000]}, ip_mac)
    fs.t += 5
    rates, totals = r.sample_traffic({"192.0.2.23": [100, 200]}, ip_mac)   # nft table recreated
    assert totals["a4:83:e7:12:4f:01"] == [5100, 9200]
    assert rates["a4:83:e7:12:4f:01"] == [160, 320]


def test_reserve_rename_and_pause_a_device():
    r, fs = router(files={api.LEASES: LEASES})
    mac = "a4:83:e7:12:4f:01"
    r.act("device", {"mac": mac, "name": "Work iPhone", "reserved": True, "reserved_ip": "192.0.2.23"})
    assert fs.u["satmux.dev_a483e7124f01.name"] == "Work iPhone"
    assert fs.u["dhcp.satmux_a483e7124f01.ip"] == "192.0.2.23"
    assert fs.u["dhcp.satmux_a483e7124f01.mac"] == mac
    r.act("device", {"mac": mac, "paused": True})
    assert ["nft", "add", "element", "inet", "satmux_acct", "paused", "{ " + mac + " }"] in fs.ran
    assert fs.u["satmux.dev_a483e7124f01.paused"] == "1"
    r.act("device", {"mac": mac, "reserved": False})
    assert "dhcp.satmux_a483e7124f01" not in fs.u


@pytest.mark.parametrize("ip, err", [("198.51.100.5", "Must be between 192.0.2.1 and 192.0.2.254."),
                                     ("192.0.2.1", "Address used by the router."),
                                     ("nope", "Invalid IP address."), ("192.0.2.31", "Address already reserved.")])
def test_reservation_checks(ip, err):
    r, fs = router(uci={"dhcp.other": "host", "dhcp.other.mac": "f0:18:98:3a:c2:11", "dhcp.other.ip": "192.0.2.31"})
    with pytest.raises(api.ApiError, match=err):
        r.act("device", {"mac": "a4:83:e7:12:4f:01", "reserved": True, "reserved_ip": ip})


def test_forget_removes_name_and_reservation():
    r, fs = router()
    mac = "a4:83:e7:12:4f:01"
    r.act("device", {"mac": mac, "name": "Old Phone", "reserved": True, "reserved_ip": "192.0.2.40"})
    r.act("forget", {"mac": mac})
    assert not any(k.startswith(("satmux.dev_a483", "dhcp.satmux_a483")) for k in fs.u)


# ---------------------------------------------------------------- network settings
def test_moving_the_router_moves_reservations_and_dhcp_range():
    r, fs = router(uci={"dhcp.h1": "host", "dhcp.h1.mac": "a4:83:e7:12:4f:01", "dhcp.h1.ip": "192.0.2.23"})
    r.act("lan", {"router_ip": "198.51.100.1", "dhcp_start": "198.51.100.100", "dhcp_end": "198.51.100.199"})
    assert fs.u[pyapi.LAN_IP] == "198.51.100.1"
    assert fs.u[pyapi.DHCP_START] == "100" and fs.u[pyapi.DHCP_LIMIT] == "100"
    assert fs.u["dhcp.h1.ip"] == "198.51.100.23"
    assert ("add_list", "dhcp.@dnsmasq[0].address=/satmux.router/198.51.100.1") in fs.lists


@pytest.mark.parametrize("body, err", [
    ({"router_ip": "8.8.8.8", "dhcp_start": "8.8.8.100", "dhcp_end": "8.8.8.200"}, "Use a private address."),
    ({"router_ip": f"{SHARED}.1", "dhcp_start": f"{SHARED}.100", "dhcp_end": f"{SHARED}.200"}, "Address in use."),
    ({"router_ip": "198.51.100.1", "dhcp_start": "192.0.2.100", "dhcp_end": "198.51.100.200"}, "Must be in 198.51.100.x."),
    ({"router_ip": "198.51.100.1", "dhcp_start": "198.51.100.200", "dhcp_end": "198.51.100.100"}, "End must be after start."),
    ({"router_ip": "198.51.100.150", "dhcp_start": "198.51.100.100", "dhcp_end": "198.51.100.200"}, "Must be outside the DHCP range."),
])
def test_network_checks(body, err):
    r, fs = router()
    with pytest.raises(api.ApiError, match=err):
        r.act("lan", body)


def test_join_open_and_secure_networks_on_the_right_radio():
    scan = json.dumps({"radio0": {"interfaces": [{"ifname": "phy0-ap0"}]}})
    res = json.dumps({"results": [{"ssid": "Cabin-WiFi", "quality": 60, "quality_max": 70, "channel": 36,
                                   "encryption": {"enabled": False}},
                                  {"ssid": "Lounge", "quality": 50, "quality_max": 70, "channel": 6,
                                   "encryption": {"enabled": True}}]})
    r, fs = router(cmds={"ubus call network.wireless status": (0, scan), "ubus call iwinfo scan": (0, res)})
    r.act("join", {"ssid": "Cabin-WiFi"})
    assert fs.u["wireless.satmux_sta.device"] == "radio1"           # 5 GHz network, 5 GHz radio
    assert fs.u["wireless.satmux_sta.encryption"] == "none"
    assert fs.u["wireless.satmux_sta.network"] == "wwan"
    assert "Cabin-WiFi" in r.known_networks()
    r.act("join", {"ssid": "Lounge", "pass": "lounge-pass"})
    assert fs.u["wireless.satmux_sta.encryption"] == "psk2" and fs.u["wireless.satmux_sta.key"] == "lounge-pass"


def test_scan_sees_every_channel_on_a_radio_running_access_points():
    # found on a Mango: the 5 GHz radio's access point scans only its own channels (36-48) and
    # missed a plane on 149; a temporary station sees them all, and a joined station scans as is
    scan = json.dumps({"radio0": {"interfaces": [{"ifname": "phy0-sta0", "config": {"mode": "sta"}}]},
                       "radio1": {"interfaces": [{"ifname": "phy1-ap0", "config": {"mode": "ap"}}]}})
    channels = ("Band 2:\n\t* 5180 MHz [36]\n\t  Maximum TX power: 23.0 dBm\n\t* 5200 MHz [40]\n\t* 5220 MHz [44]\n"
                "\t* 5240 MHz [48]\n\t* 5260 MHz [52]\n\t  Maximum TX power: 20.0 dBm\n\t  Radar detection\n"
                "\t* 5745 MHz [149]\n\t  Maximum TX power: 13.0 dBm\n\t* 5900 MHz [180] (disabled)\n")
    lounge = ("BSS 02:00:00:00:00:01(on scan-radio1)\n\tfreq: 5180\n\tcapability: ESS Privacy (0x0011)\n"
              "\tsignal: -80.00 dBm\n\tlast seen: 195671.183s [boottime]\n\tlast seen: 300 ms ago\n\tSSID: Lounge\n\tRSN:\t * Version: 1\n")
    plane = ("BSS 44:38:e8:f6:ff:27(on scan-radio1)\n\tfreq: 5745.0\n\tcapability: ESS (0x0001)\n"
             "\tsignal: -40.00 dBm\n\tlast seen: 195671.201s [boottime]\n\tlast seen: 320 ms ago\n\tSSID: Plane-WiFi\n")
    gone = ("BSS 02:00:00:00:00:09(on scan-radio1)\n\tfreq: 5745\n\tcapability: ESS (0x0001)\n"
            "\tsignal: -50.00 dBm\n\tlast seen: 23680 ms ago\n\tSSID: Old-Cache\n")
    stale = lounge.replace("300 ms", "2400 ms")   # the next chunk prints Lounge again from the cache
    empty = json.dumps({"results": []})
    r, fs = router(cmds={"ubus call network.wireless status": (0, scan), "ubus call iwinfo scan": (0, empty),
                         "iw dev scan-radio1 info": (0, "Interface scan-radio1\n\twiphy 1\n"),
                         "iw phy phy1 channels": (0, channels),
                         "timeout 8 iw dev scan-radio1 scan freq 5180": (0, lounge + gone),
                         "timeout 8 iw dev scan-radio1 scan freq 5745": (0, stale + plane + gone),
                         "iw ": (0, ""), "ip link set": (0, "")},
                   files={"/sys/class/net/phy1-ap0/phy80211/name": "phy1\n"})
    nets = {n["ssid"]: n for n in r.scan()["networks"]}
    assert nets["Plane-WiFi"]["band"] == 5 and not nets["Plane-WiFi"]["secure"] and nets["Lounge"]["secure"]
    assert nets["Plane-WiFi"]["signal"] == round(70 / 70, 2) or nets["Plane-WiFi"]["signal"] > nets["Lounge"]["signal"]
    assert ["iw", "phy", "phy1", "interface", "add", "scan-radio1", "type", "managed"] in fs.ran
    assert "Old-Cache" not in nets                               # only what this scan saw
    # four channels at a time; radar and disabled channels left out
    assert ["timeout", "8", "iw", "dev", "scan-radio1", "scan", "freq", "5180", "5200", "5220", "5240"] in fs.ran
    assert ["timeout", "8", "iw", "dev", "scan-radio1", "scan", "freq", "5745"] in fs.ran
    assert ["ubus", "call", "iwinfo", "scan", '{"device": "phy0-sta0"}'] in fs.ran
    assert ["iw", "dev", "scan-radio1", "del"] in fs.ran
    # a network nobody sees is not joined blind
    with pytest.raises(api.ApiError, match="Can't find Nowhere"):
        r.act("join", {"ssid": "Nowhere"})


def test_forget_network_leaves_it_and_stops_knowing_it():
    r, fs = router(uci={"satmux.net_ab12": "network", "satmux.net_ab12.ssid": "Plane-WiFi",
                        "satmux.net_cd34": "network", "satmux.net_cd34.ssid": "Lounge",
                        "wireless.satmux_sta": "wifi-iface", "wireless.satmux_sta.device": "radio1",
                        "wireless.satmux_sta.ssid": "Plane-WiFi", "wireless.satmux_sta.mode": "sta",
                        "wireless.satmux_sta.disabled": "0", "wireless.radio0.band": "2g", "wireless.radio1.band": "5g"})
    r.act("forget_network", {"ssid": "Lounge"})                      # known, not joined: nothing reloads
    assert r.known_networks() == ["Plane-WiFi"] and [api.WIFI_RELOAD] not in fs.spawned
    r.act("forget_network", {"ssid": "Plane-WiFi"})
    assert r.known_networks() == [] and fs.u["wireless.satmux_sta.disabled"] == "1"
    assert "wireless.satmux_sta.ssid" not in fs.u and r.sta_radio() is None
    assert [api.WIFI_RELOAD] in fs.spawned
    with pytest.raises(api.ApiError):
        r.act("forget_network", {"ssid": ""})


def test_scan_uses_the_idle_radio_too():
    # before joining, the 2.4 GHz radio runs nothing: it scans by its own name
    scan = json.dumps({"radio0": {"interfaces": []}, "radio1": {"interfaces": [{"ifname": "phy1-ap0"}]}})
    res = json.dumps({"results": [{"ssid": "Plane-WiFi", "quality": 60, "quality_max": 70, "channel": 11,
                                   "encryption": {"enabled": False}}]})
    r, fs = router(cmds={"ubus call network.wireless status": (0, scan), "ubus call iwinfo scan": (0, res)})
    nets = r.scan()["networks"]
    assert [n["ssid"] for n in nets] == ["Plane-WiFi"] and nets[0]["band"] == 2
    assert ["ubus", "call", "iwinfo", "scan", '{"device": "radio0"}'] in fs.ran
    assert ["ubus", "call", "iwinfo", "scan", '{"device": "phy1-ap0"}'] in fs.ran


# ---------------------------------------------------------------- latency and saved round trips
def test_latency_history_and_daily_saved_round_trips_survive_client_restart():
    r, fs = router()
    status = {"time": int(fs.t), "rtt_ms": 640.0, "rtt_saved": 100, "opens": 50, "carriers": 12, "wanted": 12}
    fs.files[api.STATUS] = json.dumps(status)
    r.sample()
    for rtt, saved in [(650.0, 160), (630.0, 20)]:   # the client restarted before the last sample
        fs.t += 60
        fs.files[api.STATUS] = json.dumps({**status, "time": int(fs.t), "rtt_ms": rtt, "rtt_saved": saved})
        r.sample()
    lat = r.latency()
    assert lat["series"] == [640, 650, 630] and lat["now_ms"] == 630.0
    assert lat["typical_ms"] == [630, 650]
    assert r.daily()["rtt_saved"] == 100 + 60 + 20


def test_saved_round_trips_start_again_at_midnight():
    r, fs = router()
    status = {"time": int(fs.t), "rtt_ms": 640.0, "rtt_saved": 100, "opens": 50, "carriers": 12, "wanted": 12}
    fs.files[api.STATUS] = json.dumps(status)
    r.sample()
    fs.t += 86400
    fs.files[api.STATUS] = json.dumps({**status, "time": int(fs.t), "rtt_saved": 130, "opens": 55})
    r.sample()
    assert r.daily()["rtt_saved"] == 30 and r.daily()["opens"] == 5


def test_stale_status_shows_no_latency():
    r, fs = router()
    fs.files[api.STATUS] = json.dumps({"time": int(fs.t) - 60, "rtt_ms": 640.0})
    assert r.latency()["now_ms"] is None


# ---------------------------------------------------------------- speed test helpers
@python_only
def test_parse_ping_full_and_busybox():
    full = "20 packets transmitted, 19 received, 5% packet loss, time 3805ms\nrtt min/avg/max/mdev = 590.1/642.3/880.0/42.6 ms"
    assert api.parse_ping(full) == {"loss": 5.0, "latency": 642, "jitter": 42.6}
    bb = "20 packets transmitted, 20 packets received, 0% packet loss\nround-trip min/avg/max = 600.0/640.0/700.0 ms"
    assert api.parse_ping(bb) == {"loss": 0.0, "latency": 640, "jitter": 50.0}


def test_speedtest_action_starts_once():
    r, fs = router()
    r.act("speedtest", {})
    r.act("speedtest", {})
    assert len([s for s in fs.spawned if s[-1] == "speedtest"]) == 1


@python_only
def test_speedtest_run_records_a_result():
    r, fs = router(cmds={"ip route get": (0, "1.1.1.1 via 198.51.100.1 dev phy1-sta0 src 198.51.100.5"),
                         "curl -s -o /dev/null --max-time 20 -w %{time_appconnect} --interface": (0, "2.480"),
                         "curl -s -o /dev/null --max-time 20 -w %{time_appconnect} --socks5-hostname": (0, "0.860"),
                         "curl -s -o /dev/null --max-time 20 -w %{time_total}": (0, "1.300"),
                         "ping": (0, "20 packets transmitted, 20 received, 1.8% packet loss\nrtt min/avg/max/mdev = 600/642/700/84 ms")})
    st = api.SpeedTest(r)
    st.sock = lambda host, port, via, tls=False: 1900 if via != "satmux" else 700
    st.page = lambda url, via: 2000 if via == "satmux" else 5000
    doc = st.run()
    assert doc["direct"]["pages"] == {"Wikipedia": 5000, "BBC News": 5000, "GitHub": 5000, "Apple": 5000}
    assert doc["satmux"]["pages"]["Apple"] == 2000
    assert doc["direct"]["web"] == 2480 and doc["satmux"]["web"] == 860
    assert doc["direct"]["ssh"] == 1900 and doc["satmux"]["mail"] == 700
    assert doc["direct"]["loss"] == 1.8 and doc["satmux"]["loss"] == 0.0
    assert "down" not in doc["direct"]
    assert json.loads(fs.files[api.SPEEDTESTS])[0] == doc
    assert json.loads(fs.files[api.SPEED_RUN])["running"] is False


@python_only
def test_page_assets_takes_scripts_styles_images_in_order():
    html = ("<link rel='stylesheet' href='/a.css'><link rel=canonical href='/x'><script src=\"https://cdn.example/b.js\"></script>"
            "<img alt=x src='c.png?w=1&amp;h=2'><script src='/a.css'></script><img src='http://plain/d.png'>")
    assert api.page_assets(html, "https://site.example/news/") == [
        "https://site.example/a.css", "https://cdn.example/b.js", "https://site.example/news/c.png?w=1&h=2"]
    assert len(api.page_assets("".join(f"<img src='/{i}.png'>" for i in range(30)), "https://s.example/")) == 12


@python_only
def test_page_load_times_page_and_assets_and_falls_back_without_zlib():
    r, fs = router(cmds={"curl -s -L --max-time 20 -A": (0, "<script src='/app.js'></script>\nhttps://site.example/")})
    st = api.SpeedTest(r)
    ticks = iter([10.0, 12.5])
    st.clock = lambda: next(ticks)
    assert st.page("https://site.example/", "satmux") == 2500
    page_call, asset_call = fs.ran
    assert "--socks5-hostname" in page_call and "--compressed" in page_call
    assert "-Z" in asset_call and "https://site.example/app.js" in asset_call
    calls = []

    def run(args, input=None, timeout=20):
        calls.append(args)
        return (2, "") if "--compressed" in args else (0, "<p>hi</p>\nhttps://site.example/")   # OpenWrt curl: exit 2
    fs.run = run
    ticks = iter([0.0, 1.0])
    assert st.page("https://site.example/", "phy1-sta0") == 1000
    assert len(calls) == 2 and "--compressed" not in calls[1] and "--interface" in calls[1]


@python_only
def test_page_load_failure_is_none_and_order_alternates():
    r, fs = router(cmds={"ip route get": (0, "1.1.1.1 dev phy1-sta0")})
    st = api.SpeedTest(r)
    assert st.page("https://site.example/", "satmux") is None
    seen = []
    st.page = lambda url, via: seen.append(via) or 100
    out = st.pages()
    assert seen == ["phy1-sta0", "satmux", "satmux", "phy1-sta0", "phy1-sta0", "satmux", "satmux", "phy1-sta0"]
    assert set(out["direct"]) == {name for name, _ in api.SpeedTest.PAGES}


def test_parse_uci_show_handles_lists_and_quotes():
    text = ("wireless.radio0=wifi-device\nwireless.radio0.channel='36'\n"
            "firewall.@zone[1].network='wan' 'wwan'\nsatmux.dev1.name='Alex'\\''s iPhone'\n")
    out = api.parse_uci_show(text)
    assert out["wireless.radio0"] == {".type": "wifi-device", "channel": "36"}
    assert out["firewall.@zone[1]"]["network"] == ["wan", "wwan"]
    assert out["satmux.dev1"]["name"] == "Alex's iPhone"


@pytest.mark.skipif(RUST, reason="a Rust unit test (uci_reads_are_kept_until_a_change)")
def test_uci_reads_are_kept_until_a_change():
    calls = []

    class S(api.Sys):
        def run(self, args, input=None, timeout=20):
            calls.append(args)
            return 0, "network.wan=interface\nnetwork.wan.ipaddr='192.0.2.1'\n" if args[2] == "show" else "192.0.2.1\n"
    s = S()
    assert s.uci_show("network") is s.uci_show("network")
    assert s.uci("get", "network.wan.ipaddr") == s.uci("get", "network.wan.ipaddr") == "192.0.2.1"
    assert len(calls) == 2
    s.uci("set", "network.wan.ipaddr=198.51.100.1")
    s.uci_show("network")
    s.uci("get", "network.wan.ipaddr")
    assert len(calls) == 5


def test_serve_reads_the_request_nginx_proxies_and_answers_like_the_cgi(monkeypatch):
    import io
    import socket
    raw = (b"POST /cgi-bin/satmux-api/mode?x=1 HTTP/1.0\r\nHost: localhost\r\nX-Real-IP: 192.0.2.20\r\n"
           b"Cookie: satmux_session=abc\r\nX-Satmux-Token: t0k\r\nContent-Length: 17\r\nX-Other: no\r\n\r\n"
           b'{"mode": "satmux"}')
    env, body = api.read_request(io.BytesIO(raw))
    assert env == {"REQUEST_METHOD": "POST", "PATH_INFO": "/mode", "REMOTE_ADDR": "192.0.2.20", "QUERY_STRING": "x=1",
                   "HTTP_COOKIE": "satmux_session=abc", "HTTP_X_SATMUX_TOKEN": "t0k"}
    assert body == '{"mode": "satmux"}'[:17]
    assert api.read_request(io.BytesIO(b"\r\n")) is None
    big = api.read_request(io.BytesIO(b"POST /cgi-bin/satmux-api/x HTTP/1.0\r\nContent-Length: 999999\r\n\r\n"))
    assert big[1] is None

    seen = []
    if RUST:   # the binary's own handle: the -home network gets 403
        out = '{"error": "Not available on this network."}'
    else:
        out = '{"error": "No."}'

        def handle(env, body):
            seen.append((env, body))
            return 403, {"Content-Type": "application/json"}, out
        monkeypatch.setattr(api, "handle", handle)
    a, b = socket.socketpair()
    a.sendall(f"GET /cgi-bin/satmux-api/state HTTP/1.0\r\nX-Real-IP: {SHARED}.5\r\n\r\n".encode())
    api.serve_one(b)
    reply = a.recv(4096).decode()
    a.close()
    assert reply.startswith("HTTP/1.0 403 Forbidden\r\n") and f"Content-Length: {len(out)}\r\n" in reply
    assert reply.endswith("\r\n\r\n" + out)
    assert RUST or seen == [({"REQUEST_METHOD": "GET", "PATH_INFO": "/state", "REMOTE_ADDR": f"{SHARED}.5"}, "")]


# ---------------------------------------------------------------- USB Wi-Fi: a second Wi-Fi uplink
USB = {"wireless.radio2": "wifi-device", "wireless.radio2.path": "platform/1e1c0000.xhci/usb1/1-1/1-1:1.0"}


def test_usb_wifi_is_a_second_uplink_on_its_own_radio():
    scan = json.dumps({"radio0": {"interfaces": [{"ifname": "phy0-ap0"}]},
                       "radio2": {"interfaces": [{"ifname": "phy2-sta0"}]}})
    res = json.dumps({"results": [{"ssid": "Hotel", "quality": 50, "quality_max": 70, "channel": 6,
                                   "encryption": {"enabled": True}}]})
    r, fs = router(uci=USB, cmds={"ubus call network.wireless status": (0, scan), "ubus call iwinfo scan": (0, res)})
    assert r.radios() == ["radio0", "radio1"] and r.usb_radio() == "radio2"
    assert [u["id"] for u in r.uplinks(fresh=True)] == ["wifi", "wifi2", "phone", "ethernet"]
    assert r.scan("wifi2")["networks"][0]["ssid"] == "Hotel"
    assert any("phy2-sta0" in " ".join(c) for c in fs.ran)
    r.act("join", {"ssid": "Hotel", "pass": "hotel-pass", "uplink": "wifi2"})
    assert fs.u["wireless.satmux_sta2.device"] == "radio2"
    assert fs.u["wireless.satmux_sta2.network"] == "wwan2"
    assert fs.u["wireless.satmux_sta2.key"] == "hotel-pass"
    assert fs.u["wireless.radio2.disabled"] == "0"                 # the adapter comes on once joined
    assert "wireless.satmux_sta.device" not in fs.u            # the built-in uplink is left alone


def test_built_in_wifi_never_picks_the_usb_radio():
    scan = json.dumps({"radio0": {"interfaces": [{"ifname": "phy0-ap0"}]}})
    res = json.dumps({"results": [{"ssid": "Cabin-WiFi", "quality": 60, "quality_max": 70, "channel": 6}]})
    r, fs = router(uci=USB, cmds={"ubus call network.wireless status": (0, scan), "ubus call iwinfo scan": (0, res)})
    r.act("join", {"ssid": "Cabin-WiFi"})                       # 2.4 GHz unless only seen on 5 GHz
    assert fs.u["wireless.satmux_sta.device"] == "radio0"
    r.act("setup_wifi", {"home_ssid": "satmux-7Q3D", "home_pass": "h4Kp9xRt2w", "shared": False,
                         "router_pass": "router-pass-1"})
    assert "wireless.satmux_home_radio2.ssid" not in fs.u       # no access point on the adapter


def test_without_an_adapter_there_is_no_usb_wifi():
    r, fs = router()
    assert "wifi2" not in [u["id"] for u in r.uplinks(fresh=True)]
    with pytest.raises(api.ApiError, match="USB Wi-Fi adapter"):
        r.act("join", {"ssid": "Hotel", "uplink": "wifi2"})


# ---------------------------------------------------------------- requests
def test_requests_that_go_wrong():
    r, fs = router()
    session = done(r, fs)
    tok = r.csrf(session)
    assert call(r, "POST", "nope", {}, session=session, token=tok)[::2] == (404, {"error": "Unknown action."})
    assert call(r, "GET", "nope", session=session)[::2] == (404, {"error": "Not found."})
    assert call(r, "POST", "mode", raw="{bad", session=session, token=tok)[::2] == (400, {"error": "Bad request."})
    assert call(r, "POST", "mode", raw=" " * 16385, session=session, token=tok)[::2] == (413, {"error": "Too large."})
    assert call(r, "POST", "mode", {"mode": "fast"}, session=session, token=tok)[::2] == (400, {"error": "Unknown mode."})
    assert call(r, "POST", "mode", {"mode": "off"}, session="other", token=tok)[::2] == (401, {"error": "Sign in."})
    assert call(r, "POST", "update", {}, session=session, token=tok)[::2] == (400, {"error": "No update available."})
    status, headers, _ = call(r, "GET", "state", session=session)
    assert headers["Cache-Control"] == "no-store" and headers["X-Content-Type-Options"] == "nosniff"


def test_first_setup_signs_the_browser_in():
    r, fs = router()
    status, _, doc = call(r, "GET", "state")
    body = {"home_ssid": "Home", "home_pass": "12345678", "shared": False, "router_pass": "router-pass-1"}
    status, headers, _ = call(r, "POST", "setup_wifi", body, token=doc["token"])
    assert status == 200
    session = headers["Set-Cookie"].split(";")[0].split("=", 1)[1]
    status, _, doc = call(r, "GET", "state", session=session)
    assert doc["setup"]["step"] == 2 and doc["token"] == r.csrf(session)
    assert call(r, "POST", "setup_wifi", body, token=r.csrf(None))[0] == 401   # a password exists: no more open setup
    fs.u["satmux.main.setup_step"] = "4"
    status, _, doc = call(r, "POST", "setup_wifi", body, session=session, token=r.csrf(session))
    assert status == 409 and doc["error"] == "Already set up."


def test_scan_of_the_usb_adapter_through_the_api():
    scan = json.dumps({"radio0": {"interfaces": [{"ifname": "phy0-ap0"}]}, "radio2": {"interfaces": [{"ifname": "phy2-sta0"}]}})
    res = json.dumps({"results": [{"ssid": "Hotel", "quality": 50, "quality_max": 70, "channel": 6, "encryption": {"enabled": True}},
                                  {"ssid": "Hotel", "quality": 60, "quality_max": 70, "channel": 6},
                                  {"ssid": "Gate 12", "quality": 70, "quality_max": 70, "band": 5}]})
    r, fs = router(uci=USB, cmds={"ubus call network.wireless status": (0, scan), "ubus call iwinfo scan": (0, res)})
    status, _, doc = call(r, "GET", "scan", query="uplink=wifi2")
    assert doc == {"networks": [{"ssid": "Gate 12", "secure": False, "signal": 1, "band": 5},
                                {"ssid": "Hotel", "secure": False, "signal": 0.86, "band": 2}]}
    assert ["ubus", "call", "iwinfo", "scan", '{"device": "phy2-sta0"}'] in fs.ran


def test_diagnostics_shorten_mac_addresses():
    r, fs = router(files={api.LEASES: LEASES}, cmds={"ip -j neigh": (0, NEIGH), "logread": (0, "one\ntwo satmux\n")})
    status, headers, txt = call(r, "GET", "diagnostics.txt")
    assert headers["Content-Type"] == "text/plain; charset=utf-8" and "attachment" in headers["Content-Disposition"]
    assert txt.startswith("Satmux Router diagnostics\n\n{\n") and txt.endswith("\n\nLog:\none\ntwo satmux")
    assert '"a4:83:e7:xx:xx:xx"' in txt and "a4:83:e7:12:4f:01" not in txt and '"setup"' not in txt


def busy_router(api_mod):
    """A router in use: setup done, an uplink online, devices, latency, a speed test result."""
    status = {"time": 1_800_000_000, "rtt_ms": 640.5, "rtt_saved": 100, "opens": 50, "carriers": 12, "wanted": 12, "streams": 3,
              "relay": "relay.example", "uplinks": {"phy1-sta0": {"carriers": 7}}}
    up, down = "nft -j list set inet satmux_acct up", "nft -j list set inet satmux_acct down"
    fs = FakeSys(
        uci={pyapi.LAN_IP: "192.0.2.1", pyapi.DHCP_START: "100", pyapi.DHCP_LIMIT: "150", "satmux.main.setup_step": "4",
             "wireless.radio0": "wifi-device", "wireless.radio1": "wifi-device", "wireless.satmux_home_radio0": "wifi-iface",
             "wireless.satmux_home_radio0.ssid": "Home", "wireless.satmux_shared_radio0": "wifi-iface",
             "wireless.satmux_shared_radio0.ssid": "Guests", "wireless.satmux_shared_radio0.disabled": "1",
             "wireless.satmux_sta": "wifi-iface", "wireless.satmux_sta.ssid": "Café", "wireless.satmux_sta.encryption": "psk2",
             "satmux.net_1": "network", "satmux.net_1.ssid": "Café", "satmux.dev_1": "device",
             "satmux.dev_1.mac": "f0:18:98:3a:c2:11", "satmux.dev_1.name": "Work Mac", "satmux.dev_1.last_seen": "1799990000",
             "dhcp.h1": "host", "dhcp.h1.mac": "a4:83:e7:12:4f:01", "dhcp.h1.ip": "192.0.2.23", "dhcp.h1.name": "phone"},
        files={"/proc/gl-hw-info/device_sn": "MG13A2K07Q3D\n", "/usr/share/satmux/VERSION": "0.8.0\n", api_mod.LEASES: LEASES,
               api_mod.STATUS: json.dumps(status), api_mod.PROFILE: "satmux://v1/x\n", "/proc/uptime": "93784.5 1.0\n",
               "/proc/meminfo": "MemTotal: 1 kB\nMemAvailable:   65432 kB\n", "/etc/openwrt_release": "DISTRIB_RELEASE='23.05.5'\n",
               api_mod.LATENCY: json.dumps({"series": [600, 700, 650], "minute": 1}),
               api_mod.SPEEDTESTS: json.dumps([{"t": 1, "network": "Cabin", "direct": {"web": 2480}, "satmux": {"loss": 0.0}}])},
        cmds={"ip -j neigh": (0, NEIGH), up: (0, nft_set("up", [("192.0.2.23", 1000)])),
              down: (0, nft_set("down", [("192.0.2.23", 5000)])),
              "nft -j list set inet satmux_acct paused": (0, json.dumps({"nftables": [{"set": {"elem": ["a4:83:e7:12:4f:01"]}}]})),
              "ubus call network.interface.wwan status": (0, json.dumps({"l3_device": "phy1-sta0", "up": True})),
              "ubus call network.interface.tethering status": (0, json.dumps({"device": "usb0", "up": True})),
              "curl -s --interface": (0, "<HTML>Success</HTML>\n200"), "logread": (0, "a satmux line\n")})
    return api_mod.Router(fs), fs


def test_login_page_found_by_the_answer_not_its_body():
    # found on a Mango with an airline-style page: a bare redirect (no body) is a login page
    for out, want in (("<HTML>Success</HTML>\n200", "online"), ("\n302", "portal"), ("<html>Sign in</html>\n200", "portal"),
                      ("\n000", "down"), ("", "down")):
        r, fs = router(cmds={"curl -s --interface": (0, out)})
        assert r.captive("wlan0") == want, out


@pytest.mark.skipif(not RUST, reason="compares the Rust API with routerapi.py")
def test_rust_answers_like_python():
    (py, pfs), (rs, rfs) = busy_router(pyapi), busy_router(api)
    for r, fs in ((py, pfs), (rs, rfs)):
        done(r, fs)
        fs.t += 1
    a, b = py.state(), rs.state()
    assert a == b
    devs = {d["mac"]: d for d in a["devices"]}
    assert a["uplinks"][1]["state"] == "standby" and devs["a4:83:e7:12:4f:01"]["paused"] and a["latency"]["series"][-1] == 640
    private = (pyapi.ADMIN, pyapi.SESSIONS)
    assert {k: v for k, v in pfs.files.items() if k not in private} == {k: v for k, v in rfs.files.items() if k not in private}
    assert pfs.ran == rfs.ran
    pfs.t += 30
    rfs.t += 30
    assert py.diagnostics_txt() == rs.diagnostics_txt()
    env = {"REQUEST_METHOD": "GET", "PATH_INFO": "/state", "REMOTE_ADDR": "192.0.2.2"}
    assert pyapi.handle(env, "", py)[2] == api.handle(env, "", rs)[2] == '{"signin": true}'


def test_wifi_off_is_ethernet_only_and_on_brings_the_shared_network_back():
    r, fs = busy_router(api)
    for n in ("home", "shared"):
        fs.u[f"wireless.satmux_{n}_radio1"] = "wifi-iface"
    assert r.state()["wifi"] is True and r.state()["settings"]["vpn"] is True
    r.act("shared", {"enabled": True})
    fs.u["wireless.satmux_sta.device"] = "radio0"   # the uplink (Café) is on radio0: our networks go on radio1
    assert fs.u["wireless.satmux_home_radio1.disabled"] == fs.u["wireless.satmux_shared_radio1.disabled"] == "0"
    assert fs.u["wireless.satmux_home_radio0.disabled"] == fs.u["wireless.satmux_shared_radio0.disabled"] == "1"
    r.act("wifi", {"enabled": False})
    assert all(fs.u[f"wireless.satmux_{n}_radio{i}.disabled"] == "1" for n in ("home", "shared") for i in (0, 1))
    assert r.state()["wifi"] is False and [api.WIFI_RELOAD] in fs.spawned
    r.act("wifi", {"enabled": True})
    assert fs.u["wireless.satmux_home_radio1.disabled"] == fs.u["wireless.satmux_shared_radio1.disabled"] == "0"
    r.act("shared", {"enabled": False})
    r.act("wifi", {"enabled": False})
    r.act("wifi", {"enabled": True})
    assert fs.u["wireless.satmux_home_radio1.disabled"] == "0" and fs.u["wireless.satmux_shared_radio1.disabled"] == "1"


def test_home_network_needs_a_home_connection():
    r, fs = busy_router(api)
    for n in ("home", "shared"):
        fs.u[f"wireless.satmux_{n}_radio1"] = "wifi-iface"
    del fs.files[api.PROFILE]
    fs.u["satmux.main.shared_wifi"] = "1"
    assert r.state()["networks"]["shared"] == {"ssid": "Home-home", "available": False, "enabled": False, "exit": "home",
                                               "custom_name": False}
    with pytest.raises(api.ApiError, match="No home connection."):
        r.act("shared", {"enabled": True})
    r.place_aps(None)
    assert fs.u["wireless.satmux_shared_radio1.disabled"] == "1" and fs.u["wireless.satmux_home_radio1.disabled"] == "0"
    # a build without a home connection
    fs.files[api.PROFILE] = "satmux://v1/x\n"
    fs.u["satmux.main.home_exit"] = "0"
    assert r.state()["networks"]["shared"]["available"] is False


def test_turning_the_home_network_on_gives_it_a_new_password_once():
    r, fs = busy_router(api)
    for n in ("home", "shared"):
        fs.u[f"wireless.satmux_{n}_radio1"] = "wifi-iface"
    fs.u["wireless.satmux_shared_radio1.key"] = "old-guest-pass"
    out = r.act("shared", {"enabled": True})
    pw = out["password"]
    assert re.fullmatch(r"[a-z2-9]{4}-[a-z2-9]{4}-[a-z2-9]{4}", pw)
    assert fs.u["wireless.satmux_shared_radio0.key"] == fs.u["wireless.satmux_shared_radio1.key"] == pw
    assert fs.u["satmux.shared.keyed"] == "1" and fs.u["satmux.shared.exit"] == "home"
    assert ["sh", "-c", "wifi reload; /etc/init.d/satmux restart"] in fs.spawned
    assert r.state()["networks"]["shared"] == {"ssid": "Home-home", "available": True, "enabled": True, "exit": "home",
                                               "custom_name": False}
    r.act("shared", {"enabled": False})
    assert "password" not in r.act("shared", {"enabled": True})
    assert fs.u["wireless.satmux_shared_radio1.key"] == pw


def test_home_network_name_follows_the_main_one_and_has_its_own_password():
    r, fs = busy_router(api)
    for n in ("home", "shared"):
        fs.u[f"wireless.satmux_{n}_radio1"] = "wifi-iface"
    r.act("network", {"net": "home", "ssid": " Cabin ", "pass": "main-pass-1"})
    for i in (0, 1):
        assert fs.u[f"wireless.satmux_home_radio{i}.ssid"] == "Cabin" and fs.u[f"wireless.satmux_shared_radio{i}.ssid"] == "Cabin-home"
        assert fs.u[f"wireless.satmux_home_radio{i}.key"] == "main-pass-1"
        assert fs.u.get(f"wireless.satmux_shared_radio{i}.key") != "main-pass-1"
    r.act("network", {"net": "shared", "pass": "home-pass-1"})
    assert fs.u["wireless.satmux_shared_radio1.key"] == "home-pass-1" and fs.u["wireless.satmux_shared_radio1.ssid"] == "Cabin-home"
    with pytest.raises(api.ApiError, match="At least 8 characters."):
        r.act("network", {"net": "shared", "pass": ""})
    with pytest.raises(api.ApiError, match="At least 8 characters."):
        r.act("network", {"net": "shared", "ssid": "Den", "pass": "short"})
    with pytest.raises(api.ApiError, match="Name too long."):
        r.act("network", {"net": "home", "ssid": "x" * 28})


FAKE_UCI = r"""#!/usr/bin/env python3
import json, os, sys
db = os.environ["UCI_DB"]
d = json.load(open(db))
a = [x for x in sys.argv[1:] if x != "-q"]
op, arg = a[0], a[1] if len(a) > 1 else ""
def val(v):
    return " ".join(v) if isinstance(v, list) else v
if op == "get":
    if arg not in d:
        sys.exit(1)
    print(val(d[arg]))
elif op == "show":
    for k, v in d.items():
        if k == arg or k.startswith(arg + "."):
            print(f"{k}={v}" if k.count(".") == 1 else f"{k}='{val(v)}'")
elif op == "set":
    k, v = arg.split("=", 1)
    d[k] = v
elif op in ("add_list", "del_list"):
    k, v = arg.split("=", 1)
    cur = d.get(k, [])
    cur = cur if isinstance(cur, list) else cur.split()
    if op == "add_list":
        cur.append(v)
    elif v in cur:
        cur.remove(v)
    d[k] = cur
json.dump(d, open(db, "w"))
"""
MIGRATION = pathlib.Path(__file__).parent.parent / "router/openwrt/satmux/files/etc/uci-defaults/90-satmux"


def migrate(tmp_path, u, profile=True):
    bindir = tmp_path / "bin"
    bindir.mkdir(parents=True)
    for name, body in (("uci", FAKE_UCI), ("ubus", "#!/bin/sh\n"), ("wifi", "#!/bin/sh\n")):
        (bindir / name).write_text(body)
        (bindir / name).chmod(0o755)
    pf = tmp_path / "profile"
    if profile:
        pf.write_text("satmux://x\n")
    u = dict(u, **{"satmux.main.profile_file": str(pf)})
    db = tmp_path / "uci.json"
    db.write_text(json.dumps(u))
    env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}", UCI_DB=str(db), IPKG_INSTROOT=str(tmp_path))
    subprocess.run(["sh", str(MIGRATION)], env=env, check=True, capture_output=True)
    return json.loads(db.read_text())


SHARED_ROUTER = {"satmux.main": "satmux", "satmux.main.shared_wifi": "1", "satmux.shared": "lan", "satmux.shared.network": "shared",
                 "satmux.shared.home": "0", "network.shared": "interface", "network.shared.device": "br-shared",
                 "network.shared.ipaddr": pyapi.SHARED_NET, "firewall.satmux_shared": "zone",
                 "wireless.satmux_home_radio1": "wifi-iface", "wireless.satmux_home_radio1.ssid": "satmux-7Q3D",
                 "wireless.satmux_shared_radio1": "wifi-iface", "wireless.satmux_shared_radio1.ssid": "satmux-7Q3D-shared",
                 "wireless.satmux_shared_radio1.key": "maple-orbit-58", "wireless.satmux_shared_radio1.isolate": "1",
                 "firewall.wanzone": "zone", "firewall.wanzone.name": "wan"}


def test_upgrade_turns_the_shared_network_into_the_home_network(tmp_path):
    u = migrate(tmp_path, SHARED_ROUTER)
    assert u["wireless.satmux_shared_radio1.ssid"] == "satmux-7Q3D-home"
    assert u["wireless.satmux_shared_radio1.key"] == "maple-orbit-58" and u["wireless.satmux_shared_radio1.isolate"] == "0"
    assert u["satmux.shared.exit"] == "home" and u["satmux.shared.keyed"] == "1" and u["satmux.main.shared_wifi"] == "1"
    assert u["firewall.satmux_shared_tcp.dest_port"] == "18082 18083"
    assert "satmux1" in u["firewall.wanzone.device"]


def test_upgrade_records_the_home_network_for_routers_without_shared_wifi(tmp_path):
    # found on a Mango: routers set up early have no satmux.main.shared_wifi, and the init script
    # starts the -home client only when it is 1
    old = {k: v for k, v in SHARED_ROUTER.items() if k != "satmux.main.shared_wifi"}
    assert migrate(tmp_path / "a", old)["satmux.main.shared_wifi"] == "1"
    # a router already renamed by the first 0.8.6 build: backfilled too
    done = dict(old, **{"satmux.shared.exit": "home", "wireless.satmux_shared_radio1.ssid": "satmux-7Q3D-home"})
    assert migrate(tmp_path / "b", done)["satmux.main.shared_wifi"] == "1"
    off = dict(done, **{"wireless.satmux_shared_radio1.disabled": "1"})
    assert migrate(tmp_path / "c", off)["satmux.main.shared_wifi"] == "0"


def test_upgrade_without_a_home_connection_turns_the_shared_network_off(tmp_path):
    u = migrate(tmp_path, SHARED_ROUTER, profile=False)
    assert u["wireless.satmux_shared_radio1.disabled"] == "1" and u["satmux.main.shared_wifi"] == "0"
    assert u["wireless.satmux_shared_radio1.ssid"] == "satmux-7Q3D-shared" and "satmux.shared.keyed" not in u
    # once migrated, a second run changes nothing
    assert migrate(tmp_path / "again", u, profile=False) == dict(u, **{"satmux.main.profile_file": str(tmp_path / "again/profile")})


def test_upgrade_ends_stealth_mode_and_gives_the_side_switch_to_satmux(tmp_path):
    u = migrate(tmp_path, dict(SHARED_ROUTER, **{"satmux.main.mode": "stealth", "switch-button.@main[0]": "main",
                                                 "switch-button.@main[0].func": "wifi"}))
    assert u["satmux.main.mode"] == "satmux" and u["switch-button.@main[0].func"] == "satmux"
    # no switch settings (another router): nothing added
    assert "switch-button.@main[0].func" not in migrate(tmp_path / "b", SHARED_ROUTER)


def test_uplink_on_5_ghz_moves_our_networks_to_2_4_ghz():
    r, fs = busy_router(api)
    for n in ("home", "shared"):
        fs.u[f"wireless.satmux_{n}_radio1"] = "wifi-iface"
    fs.u["wireless.radio0.band"], fs.u["wireless.radio1.band"] = "2g", "5g"
    r.place_aps("radio1")
    assert fs.u["wireless.satmux_home_radio0.disabled"] == "0" and fs.u["wireless.satmux_home_radio1.disabled"] == "1"
    assert fs.u["wireless.radio0.txpower"] == str(api.AP_TXPOWER)
    r.place_aps("radio0")
    assert fs.u["wireless.satmux_home_radio1.disabled"] == "0" and "wireless.radio0.txpower" not in fs.u


def test_accelerate_vpn_restarts_satmux_with_the_new_rules():
    r, fs = busy_router(api)
    r.act("settings", {"vpn": False})
    assert fs.u["satmux.main.vpn"] == "0" and r.state()["settings"]["vpn"] is False
    assert ["/etc/init.d/satmux", "restart"] in fs.spawned


# ---------------------------------------------------------------- the second network's exit
PIN = "ab" * 32
SRV_PROFILE = (f"satmux://{'11' * 32}@home.example.com:8444?pin={PIN}&name=Router&proto=5&alt=443&kd=1"
               f"&relay=relay.example.com:8444~{PIN}"
               f"&srv=parents-house.vpn.example.com:8444~{'cd' * 32}~Parents%E2%80%99%20House"
               f"&srv=office.vpn.example.com:993~{'ef' * 32}~Office\n")
PARENTS = "parents-house.vpn.example.com"


def second_network():
    r, fs = busy_router(api)
    for n in ("home", "shared"):
        fs.u[f"wireless.satmux_{n}_radio1"] = "wifi-iface"
    fs.files[api.PROFILE] = SRV_PROFILE
    return r, fs


def test_second_network_exits_at_home_or_one_of_your_servers():
    r, fs = second_network()
    assert r.state()["exits"] == [{"id": "home", "name": "Home"}, {"id": PARENTS, "name": "Parents’ House"},
                                  {"id": "office.vpn.example.com", "name": "Office"}]
    pw = r.act("shared", {"enabled": True})["password"]
    fs.spawned.clear()
    r.act("shared_exit", {"exit": PARENTS})
    # the name follows the exit, the password stays, the client restarts on the new exit
    for i in (0, 1):
        assert fs.u[f"wireless.satmux_shared_radio{i}.ssid"] == "Home-parents-house"
        assert fs.u[f"wireless.satmux_shared_radio{i}.key"] == pw
    assert fs.u["satmux.shared.exit"] == PARENTS
    assert fs.spawned == [[api.WIFI_RELOAD], ["/etc/init.d/satmux", "restart"]]
    sh = r.state()["networks"]["shared"]
    assert sh["ssid"] == "Home-parents-house" and sh["exit"] == PARENTS and sh["custom_name"] is False
    r.act("shared", {"enabled": False})
    r.act("shared", {"enabled": True})
    assert fs.u["satmux.shared.exit"] == PARENTS   # turning it off and on keeps the exit
    with pytest.raises(api.ApiError, match="Unknown exit."):
        r.act("shared_exit", {"exit": "gone.example.com"})
    with pytest.raises(api.ApiError, match="Unknown exit."):
        r.act("shared_exit", {})
    # the same exit again: no new name, no Wi-Fi reload
    fs.spawned.clear()
    r.act("shared_exit", {"exit": PARENTS})
    assert fs.spawned == [["/etc/init.d/satmux", "restart"]]


def test_second_network_name_follows_until_you_name_it():
    r, fs = second_network()
    r.act("shared_exit", {"exit": PARENTS})
    r.act("network", {"net": "home", "ssid": "Cabin"})
    assert fs.u["wireless.satmux_shared_radio1.ssid"] == "Cabin-parents-house"
    # a name of its own stays, through exit and main network changes
    r.act("network", {"net": "shared", "ssid": " Den "})
    assert fs.u["wireless.satmux_shared_radio1.ssid"] == "Den" and fs.u["satmux.shared.custom_name"] == "1"
    r.act("shared_exit", {"exit": "home"})
    r.act("network", {"net": "home", "ssid": "Galley"})
    assert fs.u["wireless.satmux_shared_radio1.ssid"] == "Den"
    assert r.state()["networks"]["shared"] == {"ssid": "Den", "available": True, "enabled": True, "exit": "home",
                                               "custom_name": True}
    # typing the followed name again: it follows again
    r.act("network", {"net": "shared", "ssid": "Galley-home"})
    assert fs.u["satmux.shared.custom_name"] == "0"
    r.act("shared_exit", {"exit": "office.vpn.example.com"})
    assert fs.u["wireless.satmux_shared_radio1.ssid"] == "Galley-office"
    # the name stays within 32 bytes
    r.act("network", {"net": "home", "ssid": "x" * 27})
    r.act("shared_exit", {"exit": PARENTS})
    assert fs.u["wireless.satmux_shared_radio1.ssid"] == "x" * 27 + "-pare"
    # a server no longer in the profile: Home
    fs.files[api.PROFILE] = "satmux://v1/x\n"
    assert r.state()["networks"]["shared"]["exit"] == "home" and r.state()["networks"]["shared"]["ssid"] == "x" * 27 + "-home"


INIT = ROOT / "router/openwrt/satmux/files/etc/init.d/satmux"


def init_fn(name, link, ex):
    """One of the init script's profile functions, run on a profile and an exit."""
    text = INIT.read_text()
    fns = "\n".join(re.search(rf"^{n}\(\) {{\n.*?^}}\n", text, re.M | re.S).group(0)
                    for n in ("home_profile", "exit_vpn", "exit_profile"))
    return subprocess.run(["sh", "-c", fns + f'{name} "$1" "$2"', "sh", link.strip(), ex],
                          capture_output=True, text=True, check=True).stdout.strip()


def test_second_network_client_connects_to_its_exit():
    def profile(ex):
        return init_fn("exit_profile", SRV_PROFILE, ex)

    assert profile("home") == SRV_PROFILE.strip().replace(f"&relay=relay.example.com:8444~{PIN}", "")
    # kd=1: the client derives the server's key from its name
    assert profile(PARENTS) == f"satmux://{'11' * 32}@{PARENTS}:8444?pin={'cd' * 32}&name=Router&proto=5&kd=1"
    assert profile("office.vpn.example.com") == f"satmux://{'11' * 32}@office.vpn.example.com:993?pin={'ef' * 32}&name=Router&proto=5&kd=1"
    assert profile("gone.example.com") == ""


# VPNs on your servers (vpn=server~id~label~exit~cidrs): only those that carry everything, on a server the
# router can reach, are exits
VPN_PROFILE = (SRV_PROFILE.strip()
               + f"&vpn={PARENTS}~7c2e9a41~Work~1~0.0.0.0/0,::/0"
               + f"&vpn={PARENTS}~3f9a1c2e~Office%20LAN~0~198.51.100.0/24"
               + "&vpn=home.example.com~77b0d4aa~Cabin%7E%20Exit~1~0.0.0.0/0"
               + "&vpn=gone.example.com~5d1e0c3b~Elsewhere~1~0.0.0.0/0"
               + f"&vpn={PARENTS}~BAD~Bad~1~0.0.0.0/0"
               + f"&vpn={PARENTS}~7c2e9a41~Again~1~0.0.0.0/0\n")


def test_second_network_exits_through_a_vpn_that_carries_everything():
    r, fs = second_network()
    fs.files[api.PROFILE] = VPN_PROFILE
    assert r.state()["exits"] == [{"id": "home", "name": "Home"}, {"id": PARENTS, "name": "Parents’ House"},
                                  {"id": "office.vpn.example.com", "name": "Office"},
                                  {"id": "vpn:7c2e9a41", "name": "Work", "vpn": True},
                                  {"id": "vpn:77b0d4aa", "name": "Cabin~ Exit", "vpn": True}]
    r.act("shared", {"enabled": True})
    fs.spawned.clear()
    r.act("shared_exit", {"exit": "vpn:7c2e9a41"})
    # named after the VPN; its client restarts on the VPN's server
    assert fs.u["satmux.shared.exit"] == "vpn:7c2e9a41" and fs.u["wireless.satmux_shared_radio1.ssid"] == "Home-work"
    assert fs.spawned == [[api.WIFI_RELOAD], ["/etc/init.d/satmux", "restart"]]
    assert r.state()["networks"]["shared"]["exit"] == "vpn:7c2e9a41"
    r.act("shared_exit", {"exit": "vpn:77b0d4aa"})
    assert fs.u["wireless.satmux_shared_radio1.ssid"] == "Home-cabin-exit"
    for gone in ("vpn:3f9a1c2e", "vpn:5d1e0c3b", "vpn:BAD", "vpn:"):
        with pytest.raises(api.ApiError, match="Unknown exit."):
            r.act("shared_exit", {"exit": gone})
    # a VPN no longer in the profile: Home
    fs.files[api.PROFILE] = SRV_PROFILE
    assert r.state()["networks"]["shared"]["exit"] == "home" and r.state()["networks"]["shared"]["ssid"] == "Home-home"


def test_second_network_client_on_a_vpn_exit_connects_to_its_server():
    home = VPN_PROFILE.strip().replace(f"&relay=relay.example.com:8444~{PIN}", "")
    assert init_fn("exit_profile", VPN_PROFILE, "vpn:77b0d4aa") == home
    assert init_fn("exit_profile", VPN_PROFILE, "vpn:7c2e9a41").startswith(
        f"satmux://{'11' * 32}@{PARENTS}:8444?pin={'cd' * 32}&name=Router&proto=5&kd=1&vpn=")
    # the client chooses the VPN only when it carries everything and its server is in the profile
    assert init_fn("exit_vpn", VPN_PROFILE, "vpn:7c2e9a41") == PARENTS
    assert init_fn("exit_vpn", VPN_PROFILE, "vpn:77b0d4aa") == "home.example.com"
    for ex in ("vpn:3f9a1c2e", "vpn:0000", "vpn:BAD", "vpn:", "home", PARENTS):
        assert init_fn("exit_vpn", VPN_PROFILE, ex) == ""
    for ex in ("vpn:3f9a1c2e", "vpn:5d1e0c3b", "vpn:0000"):
        assert init_fn("exit_profile", VPN_PROFILE, ex) == ""
    text = INIT.read_text()
    assert '--vpn-exit "$hvpn"' in text and "unreachable default metric 4096" in text


# ---------------------------------------------------------------- Airplane Mode (the side switch)
def test_airplane_mode_turns_our_networks_off_and_keeps_the_uplink():
    r, fs = second_network()
    r.act("shared", {"enabled": True})
    fs.u["wireless.satmux_sta.device"] = "radio0"
    fs.u["wireless.satmux_sta.disabled"] = "0"
    fs.spawned.clear()
    r.airplane(True)
    assert all(fs.u[f"wireless.satmux_{n}_radio{i}.disabled"] == "1" for n in ("home", "shared") for i in (0, 1))
    assert fs.u["wireless.satmux_sta.disabled"] == "0" and fs.u["satmux.main.airplane"] == "1"
    assert fs.spawned == [[api.WIFI_RELOAD]] and r.state()["airplane"] is True
    r.act("wifi", {"enabled": True})   # Wi-Fi on the page doesn't override the switch
    assert fs.u["wireless.satmux_home_radio1.disabled"] == "1"
    r.airplane(False)
    assert fs.u["wireless.satmux_home_radio1.disabled"] == fs.u["wireless.satmux_shared_radio1.disabled"] == "0"
    assert r.state()["airplane"] is False


AIRPLANE = ROOT / "router/openwrt/satmux/files/usr/libexec/satmux/airplane.sh"


@pytest.mark.parametrize("gpio, arg, before, want", [
    ("hi", "", "0", None), ("lo", "", "0", "on"), ("lo", "off", "0", "on"), ("hi", "on", "1", "off"),
    ("lo", "", "1", None), (None, "on", "0", "on"), (None, "", "0", None),
])
def test_side_switch_reads_its_own_position(tmp_path, gpio, arg, before, want):
    # found on a Mango: gpio-496 "switch", active low; toward the dot reads hi (Wi-Fi on)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name, body in (("uci", FAKE_UCI), ("logger", "#!/bin/sh\n"), ("routerapi", f"#!/bin/sh\necho \"$@\" >> {tmp_path}/ran\n")):
        (bindir / name).write_text(body)
        (bindir / name).chmod(0o755)
    (tmp_path / "uci.json").write_text(json.dumps({"satmux.main.airplane": before}))
    (tmp_path / "gpio").write_text(f" gpio-495 (                    |reset               ) in  hi IRQ ACTIVE LOW\n"
                                   f" gpio-496 (                    |switch              ) in  {gpio} IRQ ACTIVE LOW\n" if gpio else "")
    env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}", UCI_DB=str(tmp_path / "uci.json"),
               SATMUX_GPIO=str(tmp_path / "gpio"), SATMUX_ROUTERAPI_BIN=str(bindir / "routerapi"))
    subprocess.run(["sh", str(AIRPLANE)] + ([arg] if arg else []), env=env, check=True, capture_output=True)
    ran = (tmp_path / "ran").read_text().split("\n")[0] if (tmp_path / "ran").exists() else None
    assert ran == (f"airplane {want}" if want else None)


# ---------------------------------------------------------------- Satmux Can't Connect
def tick(fs, s, carriers=0):
    fs.t += s
    st = json.loads(fs.files[api.STATUS])
    st.update(time=fs.t, carriers=carriers)
    fs.files[api.STATUS] = json.dumps(st)


def cant_connect():
    r, fs = second_network()
    tick(fs, 0)
    assert r.watch() == "ok"   # no carrier: noted, then a minute to find one
    tick(fs, 30)
    assert r.watch() == "ok" and not any(a[:3] == ["curl", "-s", "-k"] for a in fs.ran)
    tick(fs, 30)
    return r, fs


def probe(port):
    return f"curl -s -k -o /dev/null --interface phy1-sta0 --connect-timeout 4 -m 6 -w %{{time_connect}} https://home.example.com:{port}/"


def test_cant_connect_when_the_internet_works_and_no_relay_port_answers():
    r, fs = cant_connect()
    assert r.watch() == "blocked"
    assert [" ".join(a) for a in fs.ran if a[:3] == ["curl", "-s", "-k"]] == [probe(8444), probe(443), probe(993)]
    assert fs.spawned[-1] == [api.GUARD, "block"] and r.state()["reach"] == "blocked"
    tick(fs, 60)
    assert r.watch() == "blocked" and fs.spawned.count([api.GUARD, "block"]) == 1
    # Try Again: the guard comes off and the client starts again; a minute to find a carrier
    r.act("try_again", {})
    assert fs.spawned[-2:] == [[api.GUARD, "off"], ["/etc/init.d/satmux", "restart"]] and r.state()["reach"] == "ok"
    tick(fs, 20)
    assert r.watch() == "ok"
    tick(fs, 40)
    assert r.watch() == "blocked"
    # a carrier comes back: the guard comes off
    tick(fs, 60, carriers=3)
    assert r.watch() == "ok" and fs.spawned[-1] == [api.GUARD, "off"]


@pytest.mark.parametrize("why", ["portal", "offline", "port", "off", "stale"])
def test_no_cant_connect_on_a_login_page_offline_or_when_a_port_answers(why):
    r, fs = cant_connect()
    if why == "portal":
        fs.cmds["curl -s --interface"] = (0, "\n302")
    elif why == "offline":
        fs.cmds["curl -s --interface"] = (0, "\n000")
    elif why == "port":
        fs.cmds[probe(443)] = (0, "0.612")
    elif why == "off":
        fs.u["satmux.main.mode"] = "off"
    elif why == "stale":   # the client isn't running: not decided
        st = json.loads(fs.files[api.STATUS])
        fs.files[api.STATUS] = json.dumps(dict(st, time=fs.t - 30))
    assert r.watch() == "ok" and [api.GUARD, "block"] not in fs.spawned


def test_use_without_satmux_from_any_device_until_the_network_changes(monkeypatch):
    r, fs = cant_connect()
    done(r, fs)
    assert r.watch() == "blocked"
    # not signed in: the page shows Can't Connect, and only its two choices work
    status, _, doc = call(r, "GET", "state")
    assert doc == {"signin": True, "blocked": True, "token": r.csrf(None), "vpns": []}
    status, _, doc = call(r, "GET", "state", remote=f"{SHARED}.12")
    assert status == 403
    status, _, doc = call(r, "POST", "use_direct", {})
    assert status == 401
    status, _, doc = call(r, "POST", "lan", {}, token=r.csrf(None))
    assert status == 401
    status, _, doc = call(r, "POST", "use_direct", {}, token=r.csrf(None))
    assert status == 200 and fs.spawned[-1] == [api.GUARD, "direct", "wwan"]
    assert r.state()["reach"] == "direct"
    status, _, doc = call(r, "GET", "state")
    assert doc == {"signin": True}
    with pytest.raises(api.ApiError, match="Satmux is connected."):
        r.act("use_direct", {})
    tick(fs, 600)
    assert r.watch() == "direct"
    # another network: satmux again
    fs.u["wireless.satmux_sta.ssid"] = "Lounge"
    assert r.watch() == "ok" and fs.spawned[-1] == [api.GUARD, "off"] and r.state()["reach"] == "ok"


def test_cant_connect_offers_the_vpns_on_the_router():
    r, fs = cant_connect()
    done(r, fs)
    fs.files[api.PROFILE] = VPN_PROFILE
    assert r.watch() == "blocked"
    # VPNs on your servers need Satmux to reach them: none to offer
    status, _, doc = call(r, "GET", "state")
    assert doc["vpns"] == [] and r.state()["vpns"] == []
    with pytest.raises(api.ApiError, match="Unknown VPN."):
        r.act("use_vpn", {"id": "7c2e9a41"})
    # a VPN interface on the router
    fs.u.update({"satmux.office": "vpn", "satmux.office.label": " Office  VPN ", "satmux.office.network": "wgoffice",
                 "satmux.half": "vpn", "satmux.half.label": "No Interface"})
    status, _, doc = call(r, "GET", "state")
    assert doc["vpns"] == [{"id": "office", "name": "Office VPN"}]
    status, _, doc = call(r, "POST", "use_vpn", {"id": "office"})
    assert status == 401
    status, _, doc = call(r, "POST", "use_vpn", {"id": "half"}, token=r.csrf(None))
    assert status == 400 and doc == {"error": "Unknown VPN."}
    status, _, doc = call(r, "POST", "use_vpn", {"id": "office"}, token=r.csrf(None))
    assert status == 200 and fs.spawned[-1] == [api.GUARD, "direct", "wgoffice"]
    st = r.state()
    assert st["reach"] == "direct" and st["reach_vpn"] == "Office VPN" and st["vpns"] == [{"id": "office", "name": "Office VPN"}]
    with pytest.raises(api.ApiError, match="Satmux is connected."):
        r.act("use_vpn", {"id": "office"})
    # another network: satmux again
    fs.u["wireless.satmux_sta.ssid"] = "Lounge"
    assert r.watch() == "ok" and fs.spawned[-1] == [api.GUARD, "off"] and r.state()["reach_vpn"] is None


@pytest.mark.skipif(not RUST, reason="compares the Rust API with routerapi.py")
def test_rust_watches_like_python():
    out = []
    for mod in (pyapi, api):
        r, fs = busy_router(mod)
        fs.files[mod.PROFILE] = SRV_PROFILE
        res = []
        for step, carriers in ((0, 0), (30, 0), (30, 0), (60, 0), (0, None), (60, 0), (60, 2)):
            if carriers is None:
                res.append(r.act("use_direct", {}))
                fs.u["wireless.satmux_sta.ssid"] = "Lounge"
                continue
            tick(fs, step, carriers)
            res.append(r.watch())
        res.append(r.airplane(True))
        out.append((res, fs.files, fs.ran, fs.spawned, fs.u))
    assert out[0] == out[1]


ODD_ACTIONS = [
    ("mode", {"mode": True}), ("mode", {"mode": "stealth"}), ("login", {"uplink": "wifi2"}), ("login_stop", {}),
    ("settings", {"use_phone": 0, "auto_update": "yes"}), ("shared", {"enabled": 1}), ("wifi", {"enabled": 0}),
    ("wifi", {"enabled": "yes"}), ("settings", {"vpn": 0}), ("settings", {"vpn": True}), ("shared", {"enabled": []}),
    ("forget_network", {"ssid": "Nope"}), ("forget_network", {"ssid": 7}),
    ("network", {"net": "home", "ssid": "Guests"}), ("network", {"net": "shared", "ssid": " Lounge ", "pass": ""}),
    ("network", {"net": "home", "ssid": "Home", "pass": "x" * 64}), ("network", {"net": "home", "ssid": 5}),
    ("shared_exit", {"exit": "parents-house.vpn.example.com"}), ("network", {"net": "home", "ssid": "x" * 27}),
    ("shared_exit", {"exit": "office.vpn.example.com"}), ("shared_exit", {"exit": 5}), ("shared_exit", {"exit": "nope.example.com"}),
    ("network", {"net": "shared", "ssid": "Den"}), ("shared_exit", {"exit": "home"}), ("network", {"net": "shared", "ssid": "x" * 33}),
    ("network", {"net": "shared", "ssid": "x" * 27 + "-home"}), ("network", {"net": "home", "ssid": "Cabin"}),
    ("mode", {"mode": "off"}), ("try_again", {}), ("use_direct", {}), ("use_vpn", {"id": "office"}), ("use_vpn", {}),
    ("shared_exit", {"exit": "vpn:7c2e9a41"}), ("shared_exit", {"exit": "vpn:3f9a1c2e"}), ("network", {"net": "home", "ssid": "Den"}),
    ("device", {"mac": "A4:83:E7:12:4F:01", "name": "  Anna’s iPhone  ", "paused": 0}), ("device", {"mac": None}),
    ("device", {"mac": "f0:18:98:3a:c2:11", "reserved": True, "reserved_ip": "192.0.2.255"}),
    ("device", {"mac": "f0:18:98:3a:c2:11", "reserved": True, "reserved_ip": " 192.0.2.77 ", "name": "Work Mac (2)"}),
    ("device", {"mac": "f0:18:98:3a:c2:11", "reserved_ip": "192.0.2.023"}), ("device", {"mac": "f0:18:98:3a:c2:11", "reserved": None}),
    ("forget", {"mac": "18:65:90:C3:7D:44"}), ("forget", {"mac": "aa }; flush ruleset; {"}),
    ("lan", {"router_ip": "100.64.0.1", "dhcp_start": "100.64.0.10", "dhcp_end": "100.64.0.20"}),
    ("lan", {"router_ip": "203.0.113.0", "dhcp_start": "203.0.113.10", "dhcp_end": "203.0.113.20"}),
    ("lan", {"router_ip": "198.51.100.1", "dhcp_start": "198.51.100.10", "dhcp_end": "198.51.100.250"}),
    ("password", {"password": 12345678}), ("password", {"password": "new-router-pass"}),
    ("join", {"ssid": "Café", "pass": "  spaced pass  "}), ("join", {"ssid": "Gate", "uplink": "wifi3"}), ("join", {"ssid": " "}),
    ("profile", {"link": " satmux://abcdefgh "}), ("profile", {"link": "satmux://abc defgh"}),
    ("profile", {"link": "satmux://" + "a" * 8193}),
    ("setup_done", {}), ("speedtest", {}), ("speedtest", {}), ("restart", {}), ("erase", {}), ("update", {}), ("nope", {}),
    ("setup_wifi", {"home_ssid": "Home", "home_pass": "12345678", "shared": True, "shared_ssid": "Guests", "shared_pass": "87654321",
                    "router_pass": "router-pass-2"}),
]


@pytest.mark.skipif(not RUST, reason="compares the Rust API with routerapi.py")
def test_rust_acts_like_python():
    (py, pfs), (rs, rfs) = busy_router(pyapi), busy_router(api)
    for fs in (pfs, rfs):
        fs.files[api.PROFILE] = VPN_PROFILE
        fs.u["wireless.satmux_shared_radio1"] = "wifi-iface"
        fs.u.update({"satmux.office": "vpn", "satmux.office.label": "Office", "satmux.office.network": "wgoffice"})
    for action, body in ODD_ACTIONS:
        out = []
        for r in (py, rs):
            try:
                out.append(r.act(action, body))
            except (pyapi.ApiError, ValueError) as e:
                out.append((type(e).__name__, str(e), getattr(e, "status", 400)))
        out = [dict(o, password="*") if isinstance(o, dict) and "password" in o else o for o in out]
        assert out[0] == out[1], (action, body)
        for fs in (pfs, rfs):   # new -home passwords are random
            for k in [k for k in fs.u if k.startswith("wireless.satmux_shared_") and k.endswith(".key")]:
                fs.u[k] = "*"
        where = [[os.path.basename(a) if a.endswith("routerapi.py") else a for a in s] for s in pfs.spawned]
        assert pfs.u == rfs.u and where == [[os.path.basename(a) for a in s] if s[0] == "python3" else s for s in rfs.spawned]
        assert pfs.ran == rfs.ran, (action, body)
        assert getattr(pfs, "lists", []) == rfs.lists, (action, body)
        rfs.t = pfs.t = pfs.t + 7
