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
        self.modes = {}
        self.cmds = dict(cmds or {})
        self.seq = {}
        self.ran, self.ran_inputs, self.spawned = [], [], []
        self.slept, self.locks, self.at = [], [], []
        self.t = now

    def now(self):
        return self.t

    def sleep(self, secs):
        self.slept.append(secs)
        self.t += secs
        rest = []
        for t, files in self.at:
            if self.t >= t:
                self.files.update(files)
            else:
                rest.append((t, files))
        self.at = rest

    def try_lock(self, path):
        if path in self.locks:
            return False
        self.locks.append(path)
        return True

    def unlock(self, path):
        if path in self.locks:
            self.locks.remove(path)

    def read(self, path, default=None):
        return self.files.get(path, default)

    def write(self, path, text, mode=0o644):
        self.files[path] = text
        self.modes[path] = mode

    def list_dir(self, path):
        prefix = path.rstrip("/") + "/"
        out = set()
        for k in self.files:
            if k.startswith(prefix):
                rest = k[len(prefix):]
                if rest and "/" not in rest:
                    out.add(rest)
        return sorted(out)

    def remove(self, path):
        self.files.pop(path, None)
        self.modes.pop(path, None)

    def spawn(self, args):
        self.spawned.append(args)

    def run(self, args, input=None, timeout=20):
        self.ran.append(args)
        self.ran_inputs.append(input)
        key = " ".join(args)
        for k, q in self.seq.items():
            if q and key.startswith(k):
                return q.pop(0)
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


def call(r, method, path, body=None, remote="192.0.2.23", session=None, token=None, query=None, raw=None, host=None, extra_env=None):
    env = {"REQUEST_METHOD": method, "PATH_INFO": "/" + path.lstrip("/"), "REMOTE_ADDR": remote}
    if host is not None:
        env["HTTP_HOST"] = host
    if query:
        env["QUERY_STRING"] = query
    if session:
        env["HTTP_COOKIE"] = f"satmux_session={session}"
    if token:
        env["HTTP_X_SATMUX_TOKEN"] = token
    if extra_env:
        env.update(extra_env)
    status, headers, out = api.handle(env, raw if raw is not None else json.dumps(body) if body is not None else "", router=r)
    return status, headers, json.loads(out) if headers.get("Content-Type", "").startswith("application/json") else out


def portal_parts(url):
    """Parse http://portal.satmux.router/satmux/portal/<uplink>/<cap>/<rest> -> (path, uplink, cap, prefix)."""
    assert url.startswith(f"{pyapi.PORTAL_ORIGIN}/satmux/portal/"), url
    path = url[len(pyapi.PORTAL_ORIGIN):]
    tail = path[len("/satmux/portal/"):]
    uplink, cap, _ = tail.split("/", 2)
    assert len(cap) >= 32 and re.fullmatch(r"[A-Za-z0-9_-]+", cap), cap
    return path, uplink, cap, f"/satmux/portal/{uplink}/{cap}"


def pcall(r, method, path_or_url, body=None, host=pyapi.PORTAL_HOST, **kw):
    """Call a portal proxy path on the portal origin (no router session cookie or CSRF token by default)."""
    path = path_or_url[len(pyapi.PORTAL_ORIGIN):] if path_or_url.startswith(pyapi.PORTAL_ORIGIN) else path_or_url
    return call(r, method, path, body=body, host=host, **kw)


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
                                        "custom_name": False, "hidden": False}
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
    sc = headers["Set-Cookie"]
    assert status == 200 and "HttpOnly" in sc and "SameSite=Strict" in sc
    # Host-only cookie (no Domain attribute) so browsers never send it to portal.satmux.router
    assert "domain" not in sc.lower()
    # setup_wifi's Set-Cookie is host-only too
    r2, _ = router()
    st2, hdrs2, _ = call(r2, "POST", "setup_wifi", {"home_ssid": "HomeNet", "home_pass": "12345678",
                                                     "router_pass": "router-pass-1"}, token=r2.csrf(None))
    assert st2 == 200 and "satmux_session=" in hdrs2["Set-Cookie"] and "domain" not in hdrs2["Set-Cookie"].lower()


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
    assert ("add_list", "dhcp.@dnsmasq[0].address=/portal.satmux.router/198.51.100.1") in fs.lists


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
                   "HTTP_HOST": "localhost", "HTTP_COOKIE": "satmux_session=abc", "HTTP_X_SATMUX_TOKEN": "t0k"}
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


def test_usb_driver_state_and_actions():
    drv_cmd = f"{api.USB_DRIVER} check"
    r, fs = router()
    # unsupported by default
    assert r.state()["usb_driver"] == {"supported": False, "installed": False, "busy": False}
    with pytest.raises(api.ApiError, match="Not supported."):
        r.act("install_usb_driver", {})
    with pytest.raises(api.ApiError, match="Not supported."):
        r.act("remove_usb_driver", {})

    # supported, adapter plugged in without driver -> wifi2 appears with needs_driver, install refuses
    fs.cmds[drv_cmd] = (0, json.dumps({"supported": True, "installed": False, "needs_driver": True,
                                       "reason": "Unplug the adapter first."}))
    fs.files[api.UPLINK_CACHE] = "{}"
    st = r.state()
    assert st["usb_driver"] == {"supported": True, "installed": False, "busy": False}
    wifi2 = next(u for u in st["uplinks"] if u["id"] == "wifi2")
    assert wifi2["needs_driver"] is True and wifi2["state"] == "down"
    with pytest.raises(api.ApiError, match="Unplug the adapter first."):
        r.act("install_usb_driver", {})
    with pytest.raises(api.ApiError, match="Not installed."):
        r.act("remove_usb_driver", {})

    # adapter unplugged -> install spawns script once and marks busy
    fs.cmds[drv_cmd] = (0, json.dumps({"supported": True, "installed": False, "needs_driver": False, "reason": ""}))
    r.act("install_usb_driver", {})
    assert [api.USB_DRIVER, "install"] in fs.spawned
    assert r.state()["usb_driver"] == {"supported": True, "installed": False, "busy": True}
    # calling again while busy does not spawn a second install
    fs.spawned.clear()
    r.act("install_usb_driver", {})
    assert fs.spawned == []

    # installed and idle -> remove spawns script and marks busy
    fs.files[api.USB_DRIVER_RUN] = "{}"
    fs.cmds[drv_cmd] = (0, json.dumps({"supported": True, "installed": True, "needs_driver": False, "reason": ""}))
    assert r.state()["usb_driver"] == {"supported": True, "installed": True, "busy": False}
    r.act("remove_usb_driver", {})
    assert [api.USB_DRIVER, "remove"] in fs.spawned
    assert r.state()["usb_driver"] == {"supported": True, "installed": True, "busy": True}


def test_dual_wifi_uplinks_and_login_on_wifi2():
    status = {"time": 1_800_000_000, "rtt_ms": 620.0, "carriers": 12, "wanted": 12,
              "uplinks": {"phy0-sta0": {"carriers": 6}, "phy2-sta0": {"carriers": 6}}}
    r, fs = router(
        uci={**USB,
             "wireless.satmux_sta": "wifi-iface", "wireless.satmux_sta.ssid": "Cabin-WiFi", "wireless.satmux_sta.encryption": "none",
             "wireless.satmux_sta2": "wifi-iface", "wireless.satmux_sta2.ssid": "Cabin-Plus", "wireless.satmux_sta2.encryption": "none"},
        files={api.STATUS: json.dumps(status)},
        cmds={"ubus call network.interface.wwan status": (0, json.dumps({"l3_device": "phy0-sta0", "up": True})),
              "ubus call network.interface.wwan2 status": (0, json.dumps({"l3_device": "phy2-sta0", "up": True})),
              "curl -s --interface phy0-sta0": (0, "<HTML>Success</HTML>\n200"),
              "curl -s --interface phy2-sta0": (0, "<HTML>Success</HTML>\n200")},
    )
    st = r.state()
    ups = {u["id"]: u for u in st["uplinks"]}
    assert ups["wifi"]["state"] == "online" and ups["wifi"]["ssid"] == "Cabin-WiFi" and ups["wifi"]["connections"] == 6
    assert ups["wifi2"]["state"] == "online" and ups["wifi2"]["ssid"] == "Cabin-Plus" and ups["wifi2"]["connections"] == 6
    assert st["login"] is None

    # wifi2 needs captive portal login while wifi stays online
    fs.cmds["curl -s --interface phy2-sta0"] = (0, "\n302")
    fs.cmds["/usr/libexec/satmux/login.sh wwan2 5"] = (0, "login mode on phy2-sta0 for 5 min\n")
    fs.files[api.UPLINK_CACHE] = "{}"
    ups = {u["id"]: u for u in r.state()["uplinks"]}
    assert ups["wifi"]["state"] == "online" and ups["wifi2"]["state"] == "portal"

    # start login on wifi2: 3-token login.sh --status identifies wifi2 directly
    r.act("login", {"uplink": "wifi2"})
    assert ["/usr/libexec/satmux/login.sh", "wwan2", "5"] in fs.ran
    fs.cmds["/usr/libexec/satmux/login.sh --status"] = (0, "phy2-sta0 240 wwan2\n")
    st = r.state()
    assert st["login"] == {"uplink": "wifi2", "seconds": 240}
    ups = {u["id"]: u for u in st["uplinks"]}
    assert ups["wifi"]["state"] == "online" and ups["wifi2"]["state"] == "login"

    # 2-token login.sh --status still resolves wifi2 by device name
    fs.cmds["/usr/libexec/satmux/login.sh --status"] = (0, "phy2-sta0 180\n")
    fs.files[api.UPLINK_CACHE] = "{}"
    st = r.state()
    assert st["login"] == {"uplink": "wifi2", "seconds": 180}
    ups = {u["id"]: u for u in st["uplinks"]}
    assert ups["wifi"]["state"] == "online" and ups["wifi2"]["state"] == "login"

    # stop login
    fs.cmds["/usr/libexec/satmux/login.sh --stop"] = (0, "")
    fs.cmds["/usr/libexec/satmux/login.sh --status"] = (0, "")
    fs.cmds["curl -s --interface phy2-sta0"] = (0, "<HTML>Success</HTML>\n200")
    r.act("login_stop", {})
    assert r.state()["login"] is None


def test_dual_wifi_init_triggers_and_uplink_devices(tmp_path):
    # default config includes wwan2 in the uplink list
    cfg = (ROOT / "router/openwrt/satmux/files/etc/config/satmux").read_text()
    assert "list uplink 'wwan'" in cfg and "list uplink 'wwan2'" in cfg
    # migration adds wwan2 to both satmux.main.uplink and the wan firewall zone
    u = migrate(tmp_path / "mig", dict(SHARED_ROUTER, **{"satmux.main.uplink": ["wwan", "tethering", "wan"]}))
    assert "wwan2" in u["satmux.main.uplink"]
    assert "wwan2" in u["firewall.wanzone.network"]

    # init script uplink_devices and service_triggers include both wwan and wwan2
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "uci").write_text(FAKE_UCI)
    (bindir / "uci").chmod(0o755)
    netsh = tmp_path / "network.sh"
    netsh.write_text(
        'network_get_device() {\n'
        '  case "$2" in\n'
        '    wwan) eval "$1=phy0-sta0"; return 0 ;;\n'
        '    wwan2) eval "$1=phy2-sta0"; return 0 ;;\n'
        '    *) return 1 ;;\n'
        '  esac\n'
        '}\n'
    )
    sysnet = tmp_path / "sysnet"
    for dev in ("phy0-sta0", "phy2-sta0"):
        (sysnet / dev).mkdir(parents=True)
        (sysnet / dev / "operstate").write_text("up\n")
    db = tmp_path / "uci.json"
    db.write_text(json.dumps({"satmux.main.uplink": ["wwan", "wwan2", "tethering", "wan"]}))
    env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}", UCI_DB=str(db),
               SATMUX_NETWORK_SH=str(netsh), SATMUX_SYS_NET=str(sysnet))
    text = INIT.read_text()
    fns = "\n".join(re.search(rf"^{n}\(\) {{\n.*?^}}\n", text, re.M | re.S).group(0)
                    for n in ("uplink_devices", "service_triggers"))
    out = subprocess.run(["sh", "-c", fns + "uplink_devices"], env=env, capture_output=True, text=True, check=True).stdout.strip()
    assert out == "phy0-sta0,phy2-sta0"
    (sysnet / "phy2-sta0/operstate").write_text("down\n")
    out = subprocess.run(["sh", "-c", fns + "uplink_devices"], env=env, capture_output=True, text=True, check=True).stdout.strip()
    assert out == "phy0-sta0"
    trig = subprocess.run(
        ["sh", "-c",
         'procd_add_reload_trigger() { echo "reload $*"; }\n'
         'procd_add_interface_trigger() { echo "iface $*"; }\n' + fns + "service_triggers"],
        env=env, capture_output=True, text=True, check=True,
    ).stdout.splitlines()
    assert "iface interface.* wwan /etc/init.d/satmux restart" in trig
    assert "iface interface.* wwan2 /etc/init.d/satmux restart" in trig


def test_usb_wifi_driver_shell_suite():
    subprocess.run(["sh", str(ROOT / "tests/test_usb_wifi_driver.sh")], check=True, capture_output=True, text=True)


def test_usb_wifi_sh_sets_fils_and_country(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "uci").write_text(FAKE_UCI)
    (bindir / "wifi").write_text("#!/bin/sh\n")
    for p in (bindir / "uci", bindir / "wifi"):
        p.chmod(0o755)
    db = tmp_path / "uci.json"
    db.write_text(json.dumps({
        "wireless.radio0": "wifi-device", "wireless.radio0.country": "GB",
        "wireless.radio2": "wifi-device", "wireless.radio2.path": "platform/1e1c0000.xhci/usb1/1-1/1-1:1.0",
    }))
    env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}", UCI_DB=str(db))
    subprocess.run(["sh", str(ROOT / "router/openwrt/satmux/files/usr/libexec/satmux/usb-wifi.sh"), "on"],
                   env=env, check=True, capture_output=True)
    u = json.loads(db.read_text())
    assert u["wireless.satmux_sta2.fils"] == "0"
    assert u["wireless.radio2.country"] == "GB"
    assert u["wireless.satmux_sta2.network"] == "wwan2"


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
                                               "custom_name": False, "hidden": False}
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
                                               "custom_name": False, "hidden": False}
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
                                               "custom_name": True, "hidden": False}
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


def test_blocked_clears_within_seconds_when_carriers_return():
    r, fs = cant_connect()
    assert r.watch() == "blocked"
    fs.spawned.clear()
    # carriers come back 12 s into the minute: cleared on the 15 s check, not at the next minute
    st = json.loads(fs.files[api.STATUS])
    fs.at.append((fs.t + 12, {api.STATUS: json.dumps({**st, "time": fs.t + 12, "carriers": 4})}))
    assert r.sample_run() == "ok"
    assert fs.slept == [5, 5, 5] and fs.spawned == [[api.GUARD, "off"]]
    assert r.state()["reach"] == "ok" and fs.locks == []

    # still blocked for the whole run: checks every 5 s up to ~50 s, then lets the next cron tick take over
    r, fs = cant_connect()
    assert r.watch() == "blocked"
    fs.spawned.clear()
    assert r.sample_run() == "blocked"
    assert fs.slept == [5] * 10 and fs.spawned == [] and fs.locks == []

    # enters blocked on this run and recovers 12 s later: cleared in the same run
    r, fs = cant_connect()
    st = json.loads(fs.files[api.STATUS])
    fs.at.append((fs.t + 12, {api.STATUS: json.dumps({**st, "time": fs.t + 12, "carriers": 2})}))
    assert r.sample_run() == "ok"
    assert fs.slept == [5, 5, 5] and fs.spawned == [[api.GUARD, "block"], [api.GUARD, "off"]]


def test_sample_run_does_not_loop_when_not_blocked():
    # healthy (carriers > 0)
    r, fs = second_network()
    assert r.sample_run() == "ok" and fs.slept == [] and fs.locks == []
    # zero carriers on first tick (not blocked yet)
    tick(fs, 60, carriers=0)
    assert r.sample_run() == "ok" and fs.slept == []
    # direct (Use Without Satmux)
    r, fs = cant_connect()
    assert r.watch() == "blocked"
    r.act("use_direct", {})
    assert r.sample_run() == "direct" and fs.slept == []
    # user chooses Use Without Satmux while the blocked loop is sleeping: exits promptly
    r, fs = cant_connect()
    assert r.watch() == "blocked"
    fs.at.append((fs.t + 5, {api.REACH: json.dumps({"state": "direct", "since": fs.t + 5, "uplink": "wifi:Café"})}))
    assert r.sample_run() == "direct" and fs.slept == [5]


def test_overlapping_sample_runs_do_not_fight(tmp_path):
    r, fs = cant_connect()
    assert r.watch() == "blocked"
    fs.spawned.clear()
    tick(fs, 5, carriers=3)
    fs.locks.append(api.SAMPLE_LOCK)
    assert r.sample_run() is None
    assert fs.slept == [] and fs.spawned == [] and fs.locks == [api.SAMPLE_LOCK]
    assert r.state()["reach"] == "blocked"
    # once the lock is released, the next run clears it
    fs.locks.clear()
    assert r.sample_run() == "ok" and fs.spawned == [[api.GUARD, "off"]] and fs.locks == []
    if not RUST:
        lock = str(tmp_path / "sample.lock")
        s1, s2 = pyapi.Sys(), pyapi.Sys()
        assert s1.try_lock(lock) is True
        assert s2.try_lock(lock) is False
        s1.unlock(lock)
        assert s2.try_lock(lock) is True
        s2.unlock(lock)


GUARD_SH = ROOT / "router/openwrt/satmux/files/usr/libexec/satmux/guard.sh"


def test_guard_logs_when_cant_connect_clears(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    table = tmp_path / "table"
    log = tmp_path / "log"
    (bindir / "nft").write_text(
        f"#!/bin/sh\n"
        f"if [ \"$1\" = delete ]; then\n"
        f"  [ -f '{table}' ] && rm -f '{table}' && exit 0\n"
        f"  exit 1\n"
        f"fi\n"
        f"cat >/dev/null\n"
        f"touch '{table}'\n"
    )
    (bindir / "logger").write_text(f"#!/bin/sh\necho \"$*\" >> '{log}'\n")
    for p in (bindir / "nft", bindir / "logger"):
        p.chmod(0o755)
    env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}", SATMUX_LAN_DEVS="br-lan",
               SATMUX_DIRECT=str(tmp_path / "direct"))

    def run_guard(*args):
        subprocess.run(["sh", str(GUARD_SH), *args], env=env, check=True, capture_output=True)

    # off with no block table logs nothing
    run_guard("off")
    assert not log.exists()
    # block installs the table and logs; a second block does not log cleared
    run_guard("block")
    run_guard("block")
    assert log.read_text().splitlines() == [
        "-t satmux can't connect: no relay answers; web pages go to the router page",
        "-t satmux can't connect: no relay answers; web pages go to the router page",
    ]
    # off when the block table existed logs one clear line; a second off logs nothing
    log.unlink()
    run_guard("off")
    run_guard("off")
    assert log.read_text().splitlines() == ["-t satmux can't connect cleared"]


# ---------------------------------------------------------------- captive-portal auto-open
def test_portal_on_when_offline_and_off_when_online():
    r, fs = router()
    # no uplink up -> portal turns on in offline mode (nft + offline DNS)
    assert r.watch() == "ok"
    assert r.portal_state() == "offline"
    assert [api.PORTAL, "offline"] in fs.spawned
    # idempotent on next tick
    fs.spawned.clear()
    assert r.watch() == "ok" and fs.spawned == []

    # uplink comes up and is online: offline DNS cleared synchronously before probing, then portal off
    fs.cmds["ubus call network.interface.wwan status"] = (0, json.dumps({"l3_device": "phy0-sta0", "up": True}))
    fs.cmds["curl -s --interface phy0-sta0"] = (0, "<HTML>Success</HTML>\n200")
    assert r.watch() == "ok"
    assert [api.PORTAL, "on"] in fs.ran
    assert fs.ran.index([api.PORTAL, "on"]) < next(i for i, a in enumerate(fs.ran) if a[:3] == ["curl", "-s", "--interface"])
    assert r.portal_state() == "off" and fs.spawned == [[api.PORTAL, "off"]]

    # satmux carriers ready -> portal turns off immediately without probing uplinks
    fs.files[api.PORTAL_STATE] = json.dumps({"state": "on"})
    fs.files[api.STATUS] = json.dumps({"time": fs.t, "carriers": 6})
    fs.spawned.clear()
    assert r.sync_portal(True) == "off"
    assert r.portal_state() == "off" and fs.spawned == [[api.PORTAL, "off"]]


def test_portal_on_when_uplink_needs_signin_and_login_passes_through():
    # built-in wifi needs sign-in
    r, fs = router(cmds={
        "ubus call network.interface.wwan status": (0, json.dumps({"l3_device": "phy0-sta0", "up": True})),
        "curl -s --interface phy0-sta0": (0, "\n302"),
        "/usr/libexec/satmux/login.sh wwan 5": (0, "login mode on phy0-sta0 for 5 min\n"),
    })
    assert r.watch() == "ok"
    assert r.portal_state() == "on" and fs.spawned == [[api.PORTAL, "on"]]

    # Sign In starts login mode and turns portal off at once so portal traffic passes through
    fs.spawned.clear()
    r.act("login", {"uplink": "wifi"})
    assert r.portal_state() == "off" and fs.spawned == [[api.PORTAL, "off"]]

    # while login mode is active, watch keeps portal off
    fs.cmds["/usr/libexec/satmux/login.sh --status"] = (0, "phy0-sta0 240 wwan\n")
    fs.spawned.clear()
    assert r.watch() == "ok" and r.portal_state() == "off" and fs.spawned == []

    # stopping login while uplink still needs sign-in turns portal back on
    fs.cmds["/usr/libexec/satmux/login.sh --stop"] = (0, "")
    fs.cmds["/usr/libexec/satmux/login.sh --status"] = (0, "")
    r.act("login_stop", {})
    assert r.portal_state() == "on" and fs.spawned == [[api.PORTAL, "on"]]

    # stopping login once uplink is online turns portal off
    fs.cmds["curl -s --interface phy0-sta0"] = (0, "<HTML>Success</HTML>\n200")
    fs.spawned.clear()
    r.act("login_stop", {})
    assert r.portal_state() == "off" and fs.spawned == [[api.PORTAL, "off"]]

    # dual Wi-Fi: wifi2 (USB Wi-Fi) needs sign-in while wifi is down
    r2, fs2 = router(uci=USB, cmds={
        "ubus call network.interface.wwan2 status": (0, json.dumps({"l3_device": "phy2-sta0", "up": True})),
        "curl -s --interface phy2-sta0": (0, "\n302"),
        "/usr/libexec/satmux/login.sh wwan2 5": (0, "login mode on phy2-sta0 for 5 min\n"),
    })
    assert r2.watch() == "ok"
    assert r2.portal_state() == "on" and fs2.spawned == [[api.PORTAL, "on"]]
    fs2.spawned.clear()
    r2.act("login", {"uplink": "wifi2"})
    assert r2.portal_state() == "off" and fs2.spawned == [[api.PORTAL, "off"]]


def test_portal_not_on_in_blocked_and_off_on_use_without_satmux():
    r, fs = cant_connect()
    # simulate portal having been on before entering Can't Connect
    fs.files[api.PORTAL_STATE] = json.dumps({"state": "on"})
    assert r.watch() == "blocked"
    assert r.portal_state() == "off"
    assert [api.PORTAL, "off"] in fs.spawned and fs.spawned[-1] == [api.GUARD, "block"]

    # still off on subsequent watch ticks while blocked
    fs.spawned.clear()
    tick(fs, 60)
    assert r.watch() == "blocked" and r.portal_state() == "off" and fs.spawned == []

    # Use Without Satmux turns portal off if it was on and keeps it off
    fs.files[api.PORTAL_STATE] = json.dumps({"state": "on"})
    r.act("use_direct", {})
    assert r.portal_state() == "off"
    assert [api.PORTAL, "off"] in fs.spawned and fs.spawned[-1] == [api.GUARD, "direct", "wwan"]
    fs.spawned.clear()
    tick(fs, 60)
    assert r.watch() == "direct" and r.portal_state() == "off" and fs.spawned == []


def test_portal_updates_on_join_and_forget_network():
    scan = json.dumps({"radio0": {"interfaces": [{"ifname": "phy0-ap0"}]}})
    res = json.dumps({"results": [{"ssid": "Cabin-WiFi", "quality": 60, "quality_max": 70, "channel": 6}]})
    r, fs = router(cmds={"ubus call network.wireless status": (0, scan), "ubus call iwinfo scan": (0, res)})
    r.act("join", {"ssid": "Cabin-WiFi"})
    assert r.portal_state() == "offline" and [api.PORTAL, "offline"] in fs.spawned

    # forgetting the active uplink when no uplink is up also ensures portal is on
    fs.files[api.PORTAL_STATE] = json.dumps({"state": "off"})
    fs.spawned.clear()
    r.act("forget_network", {"ssid": "Cabin-WiFi"})
    assert r.portal_state() == "offline" and [api.PORTAL, "offline"] in fs.spawned


PORTAL_SH = ROOT / "router/openwrt/satmux/files/usr/libexec/satmux/portal.sh"
PORTAL_HOTPLUG = ROOT / "router/openwrt/satmux/files/etc/hotplug.d/iface/30-satmux-portal"


def test_portal_sh_nft_rules_exclude_private_and_login_mark_and_manage_dns(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    nft_in = tmp_path / "nft.rules"
    nft_ops = tmp_path / "nft.ops"
    dns_reloads = tmp_path / "dns.reloads"
    dns_conf = tmp_path / "dnsmasq.d/satmux-portal.conf"
    (bindir / "nft").write_text(
        f"#!/bin/sh\n"
        f"echo \"$*\" >> '{nft_ops}'\n"
        f"if [ \"$1\" = -f ]; then cat > '{nft_in}'; fi\n"
        f"exit 0\n"
    )
    (bindir / "logger").write_text("#!/bin/sh\n")
    (bindir / "reload-dns").write_text(f"#!/bin/sh\necho reload >> '{dns_reloads}'\n")
    for p in (bindir / "nft", bindir / "logger", bindir / "reload-dns"):
        p.chmod(0o755)
    env = dict(
        os.environ,
        PATH=f"{bindir}:{os.environ['PATH']}",
        SATMUX_LAN_DEVS="br-lan br-shared",
        SATMUX_PORTAL_DNSMASQ=str(dns_conf),
        SATMUX_DNSMASQ_RELOAD=str(bindir / "reload-dns"),
    )

    def run_portal(arg):
        subprocess.run(["sh", str(PORTAL_SH), arg], env=env, check=True, capture_output=True)

    # offline: nft table + dnsmasq check-host entries
    run_portal("offline")
    rules = nft_in.read_text()
    assert "table inet satmux_portal {" in rules
    assert "type nat hook prerouting priority dstnat - 5; policy accept;" in rules
    assert 'iifname { "br-lan", "br-shared" }' in rules
    assert "ip daddr != @private4" in rules
    assert "meta mark & 0xffff != 0x5a01" in rules
    assert "tcp dport 80 redirect to :8089" in rules
    for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8"):
        assert cidr in rules
    conf = dns_conf.read_text()
    for host in ("captive.apple.com", "www.apple.com", "connectivitycheck.gstatic.com", "clients3.google.com",
                 "www.google.com", "www.msftconnecttest.com", "www.msftncsi.com", "detectportal.firefox.com"):
        assert f"address=/{host}/198.51.100.1" in conf
    assert dns_reloads.read_text().splitlines() == ["reload"]
    # second offline call is idempotent on dnsmasq
    run_portal("offline")
    assert dns_reloads.read_text().splitlines() == ["reload"]

    # on (uplink up, needs sign-in): removes offline DNS entries, keeps nft redirect
    run_portal("on")
    assert not dns_conf.exists()
    assert len(dns_reloads.read_text().splitlines()) == 2
    assert "meta mark & 0xffff != 0x5a01" in nft_in.read_text()
    assert "ip daddr != @private4" in nft_in.read_text()

    # off: deletes the satmux_portal table
    run_portal("off")
    assert "delete table inet satmux_portal" in nft_ops.read_text().splitlines()


def test_portal_hotplug_triggers_only_for_uplinks(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    called = tmp_path / "called"
    cache = tmp_path / "uplinks.json"
    (bindir / "uci").write_text(FAKE_UCI)
    (bindir / "routerapi").write_text(f"#!/bin/sh\necho \"$*\" >> '{called}'\n")
    for p in (bindir / "uci", bindir / "routerapi"):
        p.chmod(0o755)
    db = tmp_path / "uci.json"
    db.write_text(json.dumps({"satmux.main.uplink": ["wwan", "wwan2", "tethering", "wan"]}))

    def run_hp(action, iface):
        env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}", UCI_DB=str(db),
                   ACTION=action, INTERFACE=iface, SATMUX_UPLINK_CACHE=str(cache),
                   SATMUX_ROUTERAPI_BIN=str(bindir / "routerapi"))
        subprocess.run(["sh", str(PORTAL_HOTPLUG)], env=env, check=True, capture_output=True)

    # non-uplink and non-ifup/ifdown are ignored
    cache.write_text('{"t": 1}')
    run_hp("ifup", "lan")
    run_hp("ifupdate", "wwan")
    assert cache.exists() and not called.exists()

    # uplink ifup/ifdown clears cache and runs routerapi portal
    run_hp("ifup", "wwan2")
    assert not cache.exists()
    for _ in range(20):
        if called.exists() and "portal" in called.read_text():
            break
        import time
        time.sleep(0.05)
    assert called.read_text().splitlines() == ["portal"]


def test_router_page_cna_constraints_and_shared_portal_rule(tmp_path):
    app_js = (ROOT / "router/openwrt/satmux/files/www/satmux/app.js").read_text()
    assert "localStorage" not in app_js and "sessionStorage" not in app_js and "window.open" not in app_js
    assert "location.href = 'http://captive.apple.com/hotspot-detect.html'" in app_js
    assert "location.hash = '#wifi'" in app_js
    u = migrate(tmp_path / "mig", SHARED_ROUTER)
    assert u["firewall.satmux_shared_portal.dest_port"] == "8089" and u["firewall.satmux_shared_portal.target"] == "ACCEPT"


@pytest.mark.skipif(not RUST, reason="compares the Rust API with routerapi.py")
def test_rust_sample_run_like_python():
    out = []
    for mod in (pyapi, api):
        r, fs = busy_router(mod)
        fs.files[mod.PROFILE] = SRV_PROFILE
        for step in (0, 30, 30):
            tick(fs, step, 0)
            r.watch()
        res = []
        # overlapping run skips everything
        fs.locks.append(mod.SAMPLE_LOCK)
        res.append(r.sample_run())
        fs.locks.clear()
        # blocked + carriers back at +12 s clears at +15 s
        st = json.loads(fs.files[mod.STATUS])
        fs.at.append((fs.t + 12, {mod.STATUS: json.dumps({**st, "time": fs.t + 12, "carriers": 3})}))
        res.append(r.sample_run())
        # ok run does not loop
        res.append(r.sample_run())
        out.append((res, fs.t, fs.slept, fs.locks, fs.files, fs.ran, fs.spawned))
    assert out[0] == out[1]


ODD_ACTIONS = [
    ("mode", {"mode": True}), ("mode", {"mode": "stealth"}), ("login", {"uplink": "wifi2"}), ("login_stop", {}),
    ("settings", {"use_phone": 0, "auto_update": "yes", "join_plane": False}), ("settings", {"join_plane": True}),
    ("shared", {"enabled": 1}), ("wifi", {"enabled": 0}),
    ("wifi", {"enabled": "yes"}), ("settings", {"vpn": 0}), ("settings", {"vpn": True}), ("shared", {"enabled": []}),
    ("forget_network", {"ssid": "Nope"}), ("forget_network", {"ssid": 7}),
    ("forget_signin", {"ssid": "KrisWorld"}), ("forget_signin", {"ssid": ""}),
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
    ("setup_done", {}), ("speedtest", {}), ("speedtest", {}),
    ("install_usb_driver", {}), ("remove_usb_driver", {}),
    ("restart", {}), ("erase", {}), ("update", {}), ("nope", {}),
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


# ---------------------------------------------------------------- remember sign-in & stable MAC
KRISFLYER_HTML = (
    '<!doctype html><title>KrisWorld Wi-Fi</title>'
    '<form method="post" action="/auth">'
    '<input type="hidden" name="csrf_token" value="{csrf}">'
    '<label for="member">KrisFlyer Number</label><input id="member" type="text" name="member">'
    '<label for="password">Password</label><input id="password" type="password" name="password">'
    '<button type="submit">Sign In</button></form>'
)


def test_stable_mac_pinned_on_join_and_never_randomized(tmp_path):
    scan = json.dumps({"radio0": {"interfaces": [{"ifname": "phy0-ap0"}]},
                       "radio1": {"interfaces": [{"ifname": "phy1-ap0"}]}})
    res = json.dumps({"results": [
        {"ssid": "KrisWorld", "quality": 60, "quality_max": 70, "channel": 6},
        {"ssid": "Lounge5G", "quality": 65, "quality_max": 70, "channel": 36},
    ]})
    r, fs = router(
        uci={**USB, "wireless.radio0.band": "2g", "wireless.radio1.band": "5g",
             "wireless.satmux_sta.macaddr": "random"},
        cmds={"ubus call network.wireless status": (0, scan), "ubus call iwinfo scan": (0, res)},
    )
    r.act("join", {"ssid": "KrisWorld"})
    mac1 = fs.u["wireless.satmux_sta.macaddr"]
    assert pyapi.mac_ok(mac1) and mac1 != "random"
    assert int(mac1.split(":")[0], 16) & 0x03 == 0x02   # unicast + locally administered
    assert fs.u["satmux.main.sta_mac"] == mac1

    # switching bands / networks keeps the exact same MAC
    r.act("join", {"ssid": "Lounge5G"})
    assert fs.u["wireless.satmux_sta.macaddr"] == mac1

    # wifi2 gets its own distinct stable MAC
    r.act("join", {"ssid": "Cabin-Plus", "uplink": "wifi2"})
    mac2 = fs.u["wireless.satmux_sta2.macaddr"]
    assert pyapi.mac_ok(mac2) and mac2 != mac1 and fs.u["satmux.main.sta2_mac"] == mac2

    # existing concrete MAC is preserved
    fs.u["wireless.satmux_sta.macaddr"] = "02:aa:bb:cc:dd:ee"
    r.act("join", {"ssid": "KrisWorld"})
    assert fs.u["wireless.satmux_sta.macaddr"] == "02:aa:bb:cc:dd:ee"

    # 90-satmux disables GL repeater MAC randomization, clears macaddr=random, and maps portal.satmux.router
    u = migrate(tmp_path / "mig", {
        **SHARED_ROUTER,
        pyapi.LAN_IP: "192.0.2.1",
        "repeater.@main[0]": "main", "repeater.@main[0].random_mac": "1",
        "wireless.satmux_sta": "wifi-iface", "wireless.satmux_sta.macaddr": "random",
        "satmux.main.sta_mac": "02:11:22:33:44:55",
    })
    assert u["repeater.@main[0].random_mac"] == "0"
    assert u["wireless.satmux_sta.macaddr"] == "02:11:22:33:44:55"
    assert "/satmux.router/192.0.2.1" in u["dhcp.@dnsmasq[0].address"]
    assert "/portal.satmux.router/192.0.2.1" in u["dhcp.@dnsmasq[0].address"]


def _http_resp(status_line, headers, body=""):
    hdr = "\r\n".join(f"{k}: {v}" for k, v in headers)
    return f"HTTP/1.1 {status_line}\r\n{hdr}\r\n\r\n{body}"


def test_portal_proxy_form_record_rewriting_replay_and_no_secret_leak():
    pw = "SuperSecretPass!99"
    r, fs = router(
        uci={"wireless.satmux_sta": "wifi-iface", "wireless.satmux_sta.ssid": "KrisWorld",
             "wireless.satmux_sta.disabled": "0"},
        cmds={"ubus call network.interface.wwan status": (0, json.dumps({"l3_device": "phy0-sta0", "up": True})),
              "logger -t satmux": (0, "")},
    )
    session = done(r, fs)
    tok = r.csrf(session)
    proxy_curl = "curl -s -k -i --proto =http,https --interface phy0-sta0"
    replay_get = "curl -s -k -L --max-redirs 8 --proto =http,https --proto-redir =http,https --interface phy0-sta0 --max-time 12"
    replay_post = "curl -s -k -L --max-redirs 8 --proto =http,https --proto-redir =http,https --interface phy0-sta0 --max-time 15"
    cap_cmd = "curl -s --interface phy0-sta0"

    # 1. Start sign-in proxy: captive check redirects to https://portal.example.com/login
    fs.seq[proxy_curl] = [
        (0, _http_resp("302 Found", [("Location", "https://portal.example.com/login")])),
    ]
    st, _, start = call(r, "POST", "portal_start", {"uplink": "wifi"}, session=session, token=tok)
    assert st == 200 and start["online"] is False
    start_path, up, cap, pfx = portal_parts(start["url"])
    assert up == "wifi" and start_path == f"{pfx}/https/portal.example.com/login"

    # 2. Load proxied airline page on portal.satmux.router (NO router session cookie): verify link
    # rewriting, header stripping, thin bar, JS wrapper, and NO router CSRF token exposed
    page_html = (
        '<!doctype html><html><head>'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'">'
        '<title>KrisWorld Wi-Fi</title></head><body>'
        '<form method="post" action="/auth">'
        '<input type="hidden" name="csrf_token" value="tok-1">'
        '<input type="text" name="member"><input type="password" name="password">'
        '<button type="submit">Sign In</button></form>'
        '<a href="https://api.example.com/help" target="_blank">Help</a>'
        '<a href="https://other.org/ext">External</a>'
        '</body></html>'
    )
    fs.seq[proxy_curl] = [(0, _http_resp("200 OK", [
        ("Content-Type", "text/html; charset=utf-8"),
        ("Set-Cookie", "kw_sid=abc123; Path=/; HttpOnly"),
        ("Content-Security-Policy", "default-src 'self'"),
        ("Strict-Transport-Security", "max-age=31536000"),
        ("X-Frame-Options", "DENY"),
    ], page_html))]
    st, hdrs, html = pcall(r, "GET", start["url"])
    assert st == 200
    hlow = {k.lower() for k in hdrs}
    for stripped in ("set-cookie", "content-security-policy", "strict-transport-security", "x-frame-options"):
        assert stripped not in hlow
    assert "Content-Security-Policy" not in html
    assert f'action="{pfx}/https/portal.example.com/auth"' in html
    assert f'href="{pfx}/https/api.example.com/help"' in html
    assert 'target="_self"' in html
    assert 'href="https://other.org/ext"' in html
    assert "Remember Sign-In" in html and 'aria-pressed="true"' in html and ">Done<" in html
    assert "XMLHttpRequest.prototype.open" in html and "window.fetch=" in html
    assert "/_bar/remember" in html and "/_bar/done" in html
    assert "http://satmux.router/satmux/" in html
    assert "X-Satmux-Token" not in html and tok not in html

    # 3. Failed submit (captive check still portal) saves NOTHING
    fs.seq[proxy_curl] = [(0, _http_resp("200 OK", [("Content-Type", "text/html")], page_html))]
    fs.seq[cap_cmd] = [(0, "\n302")]
    st, _, _ = pcall(
        r, "POST", f"{pfx}/https/portal.example.com/auth",
        raw="csrf_token=tok-1&member=8001234567&password=wrong",
        extra_env={"CONTENT_TYPE": "application/x-www-form-urlencoded",
                   "HTTP_REFERER": f"{pyapi.PORTAL_ORIGIN}{start_path}"},
    )
    assert st == 200 and r.saved_signins() == []
    # Upstream Referer is the rewritten airline URL, never the capability
    post_cmd = next(a for a in fs.ran if "POST" in a and "https://portal.example.com/auth" in a)
    assert "Referer: https://portal.example.com/login" in post_cmd and cap not in " ".join(post_cmd)

    # 4. Successful submit -> redirect to captive.apple.com -> captive check passes -> saved (0600)
    fs.seq[proxy_curl] = [
        (0, _http_resp("302 Found", [("Location", "http://captive.apple.com/"), ("Set-Cookie", "auth=1")])),
    ]
    fs.seq[cap_cmd] = [(0, "<HTML>Success</HTML>\n200"), (0, "<HTML>Success</HTML>\n200")]
    st, hdrs, _ = pcall(
        r, "POST", f"{pfx}/https/portal.example.com/auth",
        raw=f"csrf_token=tok-1&member=8001234567&password={pw}",
        extra_env={"CONTENT_TYPE": "application/x-www-form-urlencoded"},
    )
    assert st == 302 and hdrs["Location"] == "http://satmux.router/satmux/" and "Set-Cookie" not in hdrs
    saved_path = pyapi.signin_path("KrisWorld")
    assert saved_path in fs.files and fs.modes[saved_path] == 0o600
    assert ["logger", "-t", "satmux", "signed in to KrisWorld"] in fs.ran
    # Password and capability never in argv, API, diagnostics, or trace
    post_idx = next(i for i, a in enumerate(fs.ran) if "POST" in a and "https://portal.example.com/auth" in a)
    assert pw not in " ".join(fs.ran[post_idx])
    assert all(cap not in " ".join(a) for a in fs.ran)
    state_doc = r.state()
    assert state_doc["saved_signins"] == [{"ssid": "KrisWorld", "saved_at": int(fs.t)}]
    assert pw not in json.dumps(state_doc) and cap not in json.dumps(state_doc)
    diag = r.diagnostics_txt()
    assert pw not in diag and cap not in diag
    tr_st, tr_hdrs, tr_body = call(r, "GET", "signin-trace.json", session=session)
    assert tr_st == 200 and "satmux-signin-trace.json" in tr_hdrs["Content-Disposition"]
    assert pw not in json.dumps(tr_body) and "tok-1" not in json.dumps(tr_body) and cap not in json.dumps(tr_body)

    # 5. Upstream 302 Location to a portal redirect host is rewritten through the proxy
    fs.seq[proxy_curl] = [(0, _http_resp("302 Found", [("Location", "https://sso.airline.example.net/step")]))]
    st, hdrs, _ = pcall(r, "GET", f"{pfx}/https/portal.example.com/next")
    assert st == 302 and hdrs["Location"] == f"{pfx}/https/sso.airline.example.net/step"
    # The redirect host is now allowed through the proxy
    fs.seq[proxy_curl] = [(0, _http_resp("200 OK", [("Content-Type", "text/html")], "<p>SSO</p>"))]
    st, _, body = pcall(r, "GET", f"{pfx}/https/sso.airline.example.net/step")
    assert st == 200 and "<p>SSO</p>" in body

    # 6. Tap Done -> closes proxy session (authorized by capability, no router session/token)
    st, _, done_res = pcall(r, "POST", f"{pfx}/_bar/done", {})
    assert st == 200 and done_res["online"] is True and done_res["remembered"] is True

    # 7. Session expires -> watch() replays with fresh token tok-2, keeps portal off
    fs.ran.clear()
    fs.ran_inputs.clear()
    fs.spawned.clear()
    fs.seq[cap_cmd] = [
        (0, "\n302"),                     # auto_signin captive check -> portal
        (0, "<HTML>Success</HTML>\n200"), # replay_signin re-check -> online
        (0, "<HTML>Success</HTML>\n200"), # sync_portal fresh check -> online
    ]
    fs.seq[replay_get] = [(0, KRISFLYER_HTML.format(csrf="tok-2") + "\n200\nhttps://portal.example.com/login")]
    fs.seq[replay_post] = [(0, "<h1>Connected</h1>\n200\nhttps://portal.example.com/auth")]
    assert r.watch() == "ok"
    assert r.portal_state() == "off"
    assert ["logger", "-t", "satmux", "signed in to KrisWorld"] in fs.ran
    rp_idx = next(i for i, a in enumerate(fs.ran) if "POST" in a and "https://portal.example.com/auth" in a)
    assert "csrf_token=tok-2" in fs.ran_inputs[rp_idx] and "tok-1" not in fs.ran_inputs[rp_idx]
    assert pw not in fs.files[pyapi.SIGNIN_TRACE]


def test_portal_proxy_spa_fetch_and_multistep_switch_device():
    r, fs = router(
        uci={"wireless.satmux_sta": "wifi-iface", "wireless.satmux_sta.ssid": "KrisWorld",
             "wireless.satmux_sta.disabled": "0"},
        cmds={"ubus call network.interface.wwan status": (0, json.dumps({"l3_device": "phy0-sta0", "up": True})),
              "logger -t satmux": (0, "")},
    )
    session = done(r, fs)
    tok = r.csrf(session)
    proxy_curl = "curl -s -k -i --proto =http,https --interface phy0-sta0"
    replay_get = "curl -s -k -L --max-redirs 8 --proto =http,https --proto-redir =http,https --interface phy0-sta0 --max-time 12"
    replay_post = "curl -s -k -L --max-redirs 8 --proto =http,https --proto-redir =http,https --interface phy0-sta0 --max-time 15"
    cap_cmd = "curl -s --interface phy0-sta0"

    spa_html = '<!doctype html><head><meta name="csrf-token" content="{csrf}"></head><body><div id="app"></div></body>'
    fs.seq[proxy_curl] = [
        (0, _http_resp("302 Found", [("Location", "https://wifi.example.com/login")])),
        (0, _http_resp("200 OK", [("Content-Type", "text/html")], spa_html.format(csrf="m1"))),
        (0, _http_resp("200 OK", [("Content-Type", "application/json")],
                       json.dumps({"ok": False, "switch_required": True, "switch_token": "sw-1"}))),
        (0, _http_resp("200 OK", [("Content-Type", "application/json")], json.dumps({"ok": True}))),
    ]
    fs.seq[cap_cmd] = [
        (0, "\n302"),                     # still portal after step 1
        (0, "<HTML>Success</HTML>\n200"), # online after step 2
        (0, "<HTML>Success</HTML>\n200"), # sync_portal
    ]
    st, _, start = call(r, "POST", "portal_start", {"uplink": "wifi"}, session=session, token=tok)
    start_path, _, _, pfx = portal_parts(start["url"])
    assert st == 200 and start_path == f"{pfx}/https/wifi.example.com/login"

    # Load SPA page
    st, _, body = pcall(r, "GET", start["url"])
    assert st == 200 and 'content="m1"' in body

    # Step 1: SPA fetch posts JSON with seat + last_name + X-CSRF-Token header
    st, _, step1 = pcall(
        r, "POST", f"{pfx}/https/wifi.example.com/api/auth",
        raw=json.dumps({"seat": "14A", "last_name": "Tan", "csrf_token": "m1"}),
        extra_env={"CONTENT_TYPE": "application/json", "HTTP_X_CSRF_TOKEN": "m1"},
    )
    assert st == 200 and step1["switch_required"] is True
    assert r.saved_signins() == []   # not saved until captive check passes

    # Step 2: SPA fetch posts Switch Device confirmation JSON
    st, _, step2 = pcall(
        r, "POST", f"{pfx}/https/wifi.example.com/api/switch",
        raw=json.dumps({"confirm": True, "switch_token": "sw-1"}),
        extra_env={"CONTENT_TYPE": "application/json", "HTTP_X_CSRF_TOKEN": "m1"},
    )
    assert st == 200 and step2["ok"] is True
    saved = json.loads(fs.files[pyapi.signin_path("KrisWorld")])
    assert len(saved["steps"]) == 2
    assert [s["url"] for s in saved["steps"]] == ["https://wifi.example.com/api/auth", "https://wifi.example.com/api/switch"]
    assert saved["steps"][0]["fields"] == {"seat": "14A", "last_name": "Tan"}
    assert "csrf_token" in saved["steps"][0]["hidden_names"]
    assert saved["steps"][0]["csrf_header"] == "X-CSRF-Token"
    assert saved["steps"][1]["fields"] == {"confirm": True}
    assert "switch_token" in saved["steps"][1]["hidden_names"]

    # Replay refreshes both m2 and sw-2 across both JSON steps
    fs.ran.clear()
    fs.ran_inputs.clear()
    fs.seq[cap_cmd] = [(0, "\n302"), (0, "<HTML>Success</HTML>\n200"), (0, "<HTML>Success</HTML>\n200")]
    fs.seq[replay_get] = [(0, spa_html.format(csrf="m2") + "\n200\nhttps://wifi.example.com/login")]
    fs.seq[replay_post] = [
        (0, json.dumps({"ok": False, "switch_required": True, "switch_token": "sw-2"}) + "\n200\nhttps://wifi.example.com/api/auth"),
        (0, json.dumps({"ok": True}) + "\n200\nhttps://wifi.example.com/api/switch"),
    ]
    r.watch()
    posts = [(a, fs.ran_inputs[i]) for i, a in enumerate(fs.ran) if "POST" in a]
    assert len(posts) == 2
    assert "X-CSRF-Token: m2" in posts[0][0]
    assert json.loads(posts[0][1]) == {"seat": "14A", "last_name": "Tan", "csrf_token": "m2"}
    assert json.loads(posts[1][1]) == {"confirm": True, "switch_token": "sw-2"}


def test_portal_proxy_remember_off_and_never_passing_saves_nothing():
    r, fs = router(
        uci={"wireless.satmux_sta": "wifi-iface", "wireless.satmux_sta.ssid": "KrisWorld",
             "wireless.satmux_sta.disabled": "0"},
        cmds={"ubus call network.interface.wwan status": (0, json.dumps({"l3_device": "phy0-sta0", "up": True})),
              "logger -t satmux": (0, "")},
    )
    session = done(r, fs)
    tok = r.csrf(session)
    proxy_curl = "curl -s -k -i --proto =http,https --interface phy0-sta0"
    cap_cmd = "curl -s --interface phy0-sta0"

    # Case 1: switch turned off -> sign-in passes, nothing saved
    fs.seq[proxy_curl] = [
        (0, _http_resp("302 Found", [("Location", "https://portal.example.com/login")])),
        (0, _http_resp("200 OK", [("Content-Type", "text/html")], "<h1>Connected</h1>")),
    ]
    fs.seq[cap_cmd] = [(0, "<HTML>Success</HTML>\n200"), (0, "<HTML>Success</HTML>\n200")]
    st, _, start1 = call(r, "POST", "portal_start", {"uplink": "wifi"}, session=session, token=tok)
    _, _, _, pfx1 = portal_parts(start1["url"])
    st, _, rem = pcall(r, "POST", f"{pfx1}/_bar/remember", {"remember": False})
    assert st == 200 and rem["remember"] is False
    st, _, _ = pcall(r, "POST", f"{pfx1}/https/portal.example.com/auth",
                     raw="seat=14A&last_name=Tan",
                     extra_env={"CONTENT_TYPE": "application/x-www-form-urlencoded"})
    assert st == 200 and r.saved_signins() == []

    # Case 2: switch on, check never passes, Done -> nothing saved and proxy closed
    fs.seq[proxy_curl] = [
        (0, _http_resp("302 Found", [("Location", "https://portal.example.com/login")])),
        (0, _http_resp("200 OK", [("Content-Type", "text/html")], "<p>Try again</p>")),
    ]
    fs.seq[cap_cmd] = [(0, "\n302"), (0, "\n302"), (0, "\n302")]
    st, _, start2 = call(r, "POST", "portal_start", {"uplink": "wifi"}, session=session, token=tok)
    _, _, _, pfx2 = portal_parts(start2["url"])
    pcall(r, "POST", f"{pfx2}/https/portal.example.com/auth",
          raw="seat=14A&last_name=Tan",
          extra_env={"CONTENT_TYPE": "application/x-www-form-urlencoded"})
    st, _, done_res = pcall(r, "POST", f"{pfx2}/_bar/done", {})
    assert st == 200 and done_res["online"] is False and done_res["remembered"] is False
    assert r.saved_signins() == []
    # Proxy is now closed and capability is gone
    st, _, _ = pcall(r, "GET", f"{pfx2}/https/portal.example.com/login")
    assert st == 403


def test_signin_failed_replay_new_seat_popup_and_rerecord_replaces_old():
    saved_path = pyapi.signin_path("KrisWorld")
    seat_html = (
        '<!doctype html><form method="post" action="/auth">'
        '<input type="hidden" name="csrf_token" value="{csrf}">'
        '<input name="seat"><input name="last_name"></form>'
    )
    old_rec = {
        "version": 1, "ssid": "KrisWorld", "bssid": "", "saved_at": 1800000000,
        "entry_url": "https://portal.example.com/login",
        "steps": [{
            "method": "POST", "url": "https://portal.example.com/auth",
            "refresh_url": "https://portal.example.com/login", "content_type": "form",
            "csrf_header": "", "fields": {"seat": "14A", "last_name": "Tan"},
            "hidden_names": ["csrf_token"], "secret_names": [],
        }],
    }
    proxy_curl = "curl -s -k -i --proto =http,https --interface phy0-sta0"
    replay_get = "curl -s -k -L --max-redirs 8 --proto =http,https --proto-redir =http,https --interface phy0-sta0 --max-time 12"
    replay_post = "curl -s -k -L --max-redirs 8 --proto =http,https --proto-redir =http,https --interface phy0-sta0 --max-time 15"
    cap_cmd = "curl -s --interface phy0-sta0"
    r, fs = router(
        uci={"wireless.satmux_sta": "wifi-iface", "wireless.satmux_sta.ssid": "KrisWorld",
             "wireless.satmux_sta.disabled": "0"},
        files={saved_path: json.dumps(old_rec)},
        cmds={
            "ubus call network.interface.wwan status": (0, json.dumps({"l3_device": "phy0-sta0", "up": True})),
            "logger -t satmux": (0, ""),
            cap_cmd: (0, "\n302"),
            replay_get: (0, seat_html.format(csrf="tok-x") + "\n200\nhttps://portal.example.com/login"),
            replay_post: (0, '<div class="err">Seat not found</div>\n200\nhttps://portal.example.com/auth'),
        },
    )
    session = done(r, fs)
    tok = r.csrf(session)

    # 1. Old seat fails replay (2 tries), then falls back to BRIEF2 pop-up
    assert r.watch() == "ok"
    posts = [a for a in fs.ran if "POST" in a and "https://portal.example.com/auth" in a]
    assert len(posts) == 2
    assert r.portal_state() == "on" and [api.PORTAL, "on"] in fs.spawned
    assert not any(a[:2] == ["logger", "-t"] for a in fs.ran)

    # Subsequent watch tick does not hammer replay again
    fs.ran.clear()
    assert r.watch() == "ok"
    assert not any("POST" in a for a in fs.ran)

    # Airspace blackout ("down") does not trigger replay
    fs.files.pop(pyapi.SIGNIN_STATE, None)
    fs.cmds[cap_cmd] = (28, "\n000")
    fs.ran.clear()
    r.auto_signin()
    assert not any("POST" in a for a in fs.ran)

    # 2. Pop-up opens proxied airline page -> user enters new seat 22F -> replaces old 14A recording
    fs.seq[proxy_curl] = [
        (0, _http_resp("302 Found", [("Location", "https://portal.example.com/login")])),
        (0, _http_resp("200 OK", [("Content-Type", "text/html")], seat_html.format(csrf="tok-new"))),
        (0, _http_resp("200 OK", [("Content-Type", "text/html")], "<h1>Connected</h1>")),
    ]
    fs.seq[cap_cmd] = [(0, "<HTML>Success</HTML>\n200"), (0, "<HTML>Success</HTML>\n200")]
    st, _, start = call(r, "POST", "portal_start", {"uplink": "wifi"}, session=session, token=tok)
    assert st == 200
    _, _, _, pfx = portal_parts(start["url"])
    pcall(r, "GET", start["url"])
    st, _, _ = pcall(
        r, "POST", f"{pfx}/https/portal.example.com/auth",
        raw="csrf_token=tok-new&seat=22F&last_name=Tan",
        extra_env={"CONTENT_TYPE": "application/x-www-form-urlencoded"},
    )
    assert st == 200
    new_rec = json.loads(fs.files[saved_path])
    assert new_rec["steps"][0]["fields"] == {"seat": "22F", "last_name": "Tan"}

    # 3. Replay on the new flight now uses 22F and succeeds
    fs.ran.clear()
    fs.ran_inputs.clear()
    fs.seq[cap_cmd] = [(0, "\n302"), (0, "<HTML>Success</HTML>\n200"), (0, "<HTML>Success</HTML>\n200")]
    fs.seq[replay_get] = [(0, seat_html.format(csrf="tok-f2") + "\n200\nhttps://portal.example.com/login")]
    fs.seq[replay_post] = [(0, "<h1>Connected</h1>\n200\nhttps://portal.example.com/auth")]
    assert r.watch() == "ok"
    rp_idx = next(i for i, a in enumerate(fs.ran) if "POST" in a and "https://portal.example.com/auth" in a)
    assert "seat=22F" in fs.ran_inputs[rp_idx] and "csrf_token=tok-f2" in fs.ran_inputs[rp_idx]


def test_portal_proxy_not_an_open_proxy():
    r, fs = router(
        uci={"wireless.satmux_sta": "wifi-iface", "wireless.satmux_sta.ssid": "KrisWorld",
             "wireless.satmux_sta.disabled": "0"},
        cmds={"ubus call network.interface.wwan status": (0, json.dumps({"l3_device": "phy0-sta0", "up": True}))},
    )
    session = done(r, fs)
    tok = r.csrf(session)
    proxy_curl = "curl -s -k -i --proto =http,https --interface phy0-sta0"
    priv_a = ".".join(("10", "0", "0", "1"))
    priv_b = ".".join(("172", "16", "0", "1"))
    priv_c = pyapi.GL_LAN_IP

    # 1. Uplink not in sign-in -> refused (403)
    assert pcall(r, "GET", "/satmux/portal/wifi/bogus-cap/https/portal.example.com/login")[0] == 403

    # 2. Captive redirect to a private address, satmux.router, or portal.satmux.router -> portal_start refuses
    for bad_loc in (f"http://{priv_c}/admin", "http://satmux.router/satmux/", "http://portal.satmux.router/satmux/portal/wifi/x"):
        fs.seq[proxy_curl] = [(0, _http_resp("302 Found", [("Location", bad_loc)]))]
        st, _, res = call(r, "POST", "portal_start", {"uplink": "wifi"}, session=session, token=tok)
        assert st == 200 and "error" in res, bad_loc
    # Meta-refresh pointing at router/portal origin during probe -> also refused
    fs.seq[proxy_curl] = [(0, _http_resp("200 OK", [("Content-Type", "text/html")],
                                         '<meta http-equiv="refresh" content="0;url=http://portal.satmux.router/">'))]
    st, _, res = call(r, "POST", "portal_start", {"uplink": "wifi"}, session=session, token=tok)
    assert st == 200 and "error" in res
    assert pcall(r, "GET", f"/satmux/portal/wifi/bogus-cap/http/{priv_c}/admin")[0] == 403

    # Start a valid session on portal.example.com
    fs.seq[proxy_curl] = [(0, _http_resp("302 Found", [("Location", "https://portal.example.com/login")]))]
    st, _, start = call(r, "POST", "portal_start", {"uplink": "wifi"}, session=session, token=tok)
    start_path, _, cap, pfx = portal_parts(start["url"])
    assert st == 200 and start_path == f"{pfx}/https/portal.example.com/login"

    # 3. Shared network and non-LAN clients refused even with the valid capability
    assert pcall(r, "GET", start["url"], remote=f"{SHARED}.15")[0] == 403
    assert pcall(r, "GET", start["url"], remote="203.0.113.9")[0] == 403
    assert pcall(r, "GET", start["url"], remote="")[0] == 403

    # 4. Other uplink not in sign-in refused (even with wifi's capability)
    assert pcall(r, "GET", f"/satmux/portal/wifi2/{cap}/https/portal.example.com/login")[0] == 403

    # 5. Unrelated external host, private addresses, router/portal hosts, and non-http(s) schemes refused
    fs.ran.clear()
    for bad in (
        f"{pfx}/https/evil.org/steal",
        f"{pfx}/http/127.0.0.1/secret",
        f"{pfx}/http/{priv_a}/admin",
        f"{pfx}/http/{priv_b}/admin",
        f"{pfx}/http/{priv_c}/cgi-bin",
        f"{pfx}/http/169.254.169.254/latest",
        f"{pfx}/http/100.64.0.1/",
        f"{pfx}/http/192.0.2.1/satmux/",
        f"{pfx}/http/localhost/x",
        f"{pfx}/http/satmux.router/satmux/",
        f"{pfx}/http/portal.satmux.router/satmux/portal/wifi/x",
        f"{pfx}/http/[::1]/x",
        f"{pfx}/http/[::ffff:127.0.0.1]/x",
        f"{pfx}/http/2130706433/x",
        f"{pfx}/file/etc/passwd",
        f"{pfx}/ftp/portal.example.com/x",
        f"{pfx}/https/portal.example.com@evil.org/x",
    ):
        assert pcall(r, "GET", bad)[0] == 403, bad
    assert not any(a and a[0] == "curl" for a in fs.ran)

    # 6. Upstream redirects (Location, Refresh) and responses pointing at private/satmux.router/portal.satmux.router refused
    for resp in (
        _http_resp("302 Found", [("Location", "http://127.0.0.1/admin")]),
        _http_resp("302 Found", [("Location", "http://satmux.router/satmux/")]),
        _http_resp("302 Found", [("Location", "http://portal.satmux.router/satmux/portal/wifi/x")]),
        _http_resp("200 OK", [("Content-Type", "text/html"), ("Refresh", "0; url=http://satmux.router/satmux/")], "<p>ok</p>"),
        _http_resp("200 OK", [("Content-Type", "text/html"), ("Refresh", "0; url=http://portal.satmux.router/x")], "<p>ok</p>"),
        _http_resp("200 OK", [("Content-Type", "text/html")], '<meta http-equiv="refresh" content="0;url=http://satmux.router/satmux/">'),
        _http_resp("200 OK", [("Content-Type", "text/html")], '<script>fetch("http://satmux.router/cgi-bin/satmux-api/state")</script>'),
        _http_resp("200 OK", [("Content-Type", "text/html")], '<a href="http://portal.satmux.router/x">x</a>'),
    ):
        fs.seq[proxy_curl] = [(0, resp)]
        assert pcall(r, "GET", start["url"])[0] == 403, resp


def test_portal_origin_isolation_capability_and_bar_controls(monkeypatch):
    monkeypatch.setattr(api.time, "sleep", lambda s: None)
    r, fs = router(
        uci={"wireless.satmux_sta": "wifi-iface", "wireless.satmux_sta.ssid": "KrisWorld",
             "wireless.satmux_sta.disabled": "0",
             "wireless.satmux_sta2": "wifi-iface", "wireless.satmux_sta2.ssid": "Cabin2",
             "wireless.satmux_sta2.disabled": "0",
             "wireless.radio2": "wifi-device", "wireless.radio2.path": "platform/usb/1-1"},
        cmds={"ubus call network.interface.wwan status": (0, json.dumps({"l3_device": "phy0-sta0", "up": True})),
              "ubus call network.interface.wwan2 status": (0, json.dumps({"l3_device": "phy2-sta0", "up": True})),
              "ubus call iwinfo scan": (0, json.dumps({"results": [{"ssid": "Other", "quality": 50, "quality_max": 70,
                                                                    "channel": 6, "encryption": {"enabled": False}}]})),
              "ubus call network.wireless status": (0, json.dumps({"radio0": {"interfaces": [{"ifname": "phy0-ap0"}]}}))},
    )
    session = done(r, fs)
    tok = r.csrf(session)
    proxy_curl_1 = "curl -s -k -i --proto =http,https --interface phy0-sta0"
    proxy_curl_2 = "curl -s -k -i --proto =http,https --interface phy2-sta0"

    # 1. Every API and router-page request on Host: portal.satmux.router is refused (404),
    #    even with a valid session cookie and CSRF token; GET state hands out NO token.
    for portal_host in ("portal.satmux.router", "PORTAL.SATMUX.ROUTER:80", "portal.satmux.router.", "x.portal.satmux.router"):
        st, _, doc = call(r, "GET", "state", session=session, host=portal_host)
        assert st == 404 and "token" not in doc, portal_host
        st, _, doc = call(r, "GET", "state", host=portal_host)
        assert st == 404 and "token" not in doc, portal_host
        st, _, _ = call(r, "GET", "satmux/", session=session, host=portal_host)
        assert st == 404, portal_host
        st, _, _ = call(r, "GET", "scan", session=session, host=portal_host)
        assert st == 404, portal_host
        st, _, _ = call(r, "GET", "diagnostics.txt", session=session, host=portal_host)
        assert st == 404, portal_host
        st, _, _ = call(r, "GET", "signin-trace.json", session=session, host=portal_host)
        assert st == 404, portal_host
        for action, payload in (
            ("mode", {"mode": "off"}),
            ("password", {"password": "hacked-pass-1"}),
            ("erase", {}),
            ("signin", {"password": "router-pass-1"}),
            ("portal_start", {"uplink": "wifi"}),
        ):
            st, _, _ = call(r, "POST", action, payload, session=session, token=tok, host=portal_host)
            assert st == 404, (portal_host, action)
    assert fs.u.get("satmux.main.mode") != "off"
    assert r.password_ok("router-pass-1") and not r.password_ok("hacked-pass-1")

    # Start sign-in on both wifi and wifi2 (on the router origin) -> distinct portal-origin URLs & capabilities
    fs.seq[proxy_curl_1] = [(0, _http_resp("302 Found", [("Location", "https://portal.example.com/login")]))]
    st, _, start1 = call(r, "POST", "portal_start", {"uplink": "wifi"}, session=session, token=tok, host="satmux.router")
    assert st == 200
    _, _, cap1, pfx1 = portal_parts(start1["url"])

    fs.seq[proxy_curl_2] = [(0, _http_resp("302 Found", [("Location", "https://portal2.example.net/login")]))]
    st, _, start2 = call(r, "POST", "portal_start", {"uplink": "wifi2"}, session=session, token=tok, host="192.0.2.1")
    assert st == 200
    _, _, cap2, pfx2 = portal_parts(start2["url"])
    assert cap1 != cap2

    # 2. Proxy on any Host other than portal.satmux.router (satmux.router, router IP, empty, other) -> 404
    for wrong_host in ("satmux.router", "192.0.2.1", "", "localhost", "evil.example.com", "portal.satmux.router.evil.com"):
        assert pcall(r, "GET", start1["url"], host=wrong_host, session=session)[0] == 404, wrong_host
        assert pcall(r, "POST", f"{pfx1}/_bar/remember", {"remember": False},
                     host=wrong_host, session=session, token=tok)[0] == 404, wrong_host
        assert pcall(r, "POST", f"{pfx1}/_bar/done", {}, host=wrong_host, session=session, token=tok)[0] == 404, wrong_host

    # 3. Missing, wrong, truncated, or other-uplink capability -> 403
    for bad_path in (
        "/satmux/portal/wifi/",
        "/satmux/portal/wifi/https/portal.example.com/login",
        f"/satmux/portal/wifi/{cap1[:-1]}/https/portal.example.com/login",
        f"/satmux/portal/wifi/{cap2}/https/portal.example.com/login",
        f"/satmux/portal/wifi2/{cap1}/https/portal2.example.net/login",
        f"/satmux/portal/wifi/{cap2}/_bar/remember",
        f"/satmux/portal/wifi/{cap2}/_bar/done",
    ):
        assert pcall(r, "GET", bad_path)[0] == 403, bad_path
        assert pcall(r, "POST", bad_path, {})[0] == 403, bad_path

    # 4. Bar endpoints work ONLY with the capability, and ONLY toggle remember / end sign-in for that uplink
    assert pcall(r, "GET", f"{pfx1}/_bar/remember")[0] == 405
    assert pcall(r, "GET", f"{pfx1}/_bar/done")[0] == 405
    assert pcall(r, "POST", f"{pfx1}/_bar/mode", {"mode": "off"})[0] == 404
    assert pcall(r, "POST", f"{pfx1}/_bar/erase", {})[0] == 404
    assert pcall(r, "GET", f"{pfx1}/_bar/state")[0] == 404
    assert pcall(r, "POST", f"{pfx1}/_bar/remember", {"remember": False}, remote=f"{SHARED}.12")[0] == 403
    st, _, rem = pcall(r, "POST", f"{pfx1}/_bar/remember", {"remember": False})
    assert st == 200 and rem == {"ok": True, "remember": False}
    # wifi2's remember state is untouched
    s2 = json.loads(fs.files[pyapi.proxy_session_path("wifi2")])
    assert s2["remember"] is True

    # 5. Capability expires after >15 min (900 s) idle, and sliding TTL extends on activity
    fs.t += 800
    fs.seq[proxy_curl_1] = [(0, _http_resp("200 OK", [("Content-Type", "text/html")], "<p>alive</p>"))]
    assert pcall(r, "GET", start1["url"])[0] == 200
    fs.t += 800   # 800 s since last request on wifi (still valid), 1600 s since wifi2 started (expired!)
    assert pcall(r, "GET", start2["url"])[0] == 403
    assert pcall(r, "POST", f"{pfx2}/_bar/remember", {"remember": False})[0] == 403
    fs.seq[proxy_curl_1] = [(0, _http_resp("200 OK", [("Content-Type", "text/html")], "<p>still alive</p>"))]
    assert pcall(r, "GET", start1["url"])[0] == 200
    fs.t += 901   # now >15 min idle on wifi -> expired
    assert pcall(r, "GET", start1["url"])[0] == 403
    assert pcall(r, "POST", f"{pfx1}/_bar/done", {})[0] == 403
    assert pyapi.proxy_session_path("wifi") not in fs.files

    # 6. Capability gone immediately after Done, and after join on that uplink
    fs.seq[proxy_curl_1] = [(0, _http_resp("302 Found", [("Location", "https://portal.example.com/login")]))]
    st, _, start3 = call(r, "POST", "portal_start", {"uplink": "wifi"}, session=session, token=tok)
    _, _, _, pfx3 = portal_parts(start3["url"])
    assert pcall(r, "POST", f"{pfx3}/_bar/done", {})[0] == 200
    assert pcall(r, "GET", start3["url"])[0] == 403
    assert pcall(r, "POST", f"{pfx3}/_bar/done", {})[0] == 403

    fs.seq[proxy_curl_1] = [(0, _http_resp("302 Found", [("Location", "https://portal.example.com/login")]))]
    st, _, start4 = call(r, "POST", "portal_start", {"uplink": "wifi"}, session=session, token=tok)
    assert st == 200
    assert call(r, "POST", "join", {"ssid": "Other", "uplink": "wifi"}, session=session, token=tok)[0] == 200
    assert pcall(r, "GET", start4["url"])[0] == 403


def test_portal_proxy_payment_page_works_but_never_saved():
    r, fs = router(
        uci={"wireless.satmux_sta": "wifi-iface", "wireless.satmux_sta.ssid": "PaidWifi",
             "wireless.satmux_sta.disabled": "0"},
        cmds={"ubus call network.interface.wwan status": (0, json.dumps({"l3_device": "phy0-sta0", "up": True})),
              "logger -t satmux": (0, "")},
    )
    session = done(r, fs)
    tok = r.csrf(session)
    proxy_curl = "curl -s -k -i --proto =http,https --interface phy0-sta0"
    cap_cmd = "curl -s --interface phy0-sta0"

    # Case 1: card-like fields on portal page -> page still works through proxy, NEVER saved
    card_html = (
        '<form method="post" action="/pay">'
        '<input name="card" autocomplete="cc-number">'
        '<input name="cvc" autocomplete="cc-csc">'
        '<input name="exp" autocomplete="cc-exp">'
        '<button>Pay $15.99</button></form>'
    )
    fs.seq[proxy_curl] = [
        (0, _http_resp("302 Found", [("Location", "https://portal.example.com/buy")])),
        (0, _http_resp("200 OK", [("Content-Type", "text/html")], card_html)),
        (0, _http_resp("200 OK", [("Content-Type", "text/html")], "<h1>Paid</h1>")),
    ]
    fs.seq[cap_cmd] = [(0, "<HTML>Success</HTML>\n200"), (0, "<HTML>Success</HTML>\n200")]
    st, _, start = call(r, "POST", "portal_start", {"uplink": "wifi"}, session=session, token=tok)
    assert st == 200
    _, _, _, pfx = portal_parts(start["url"])
    st, _, page = pcall(r, "GET", start["url"])
    assert st == 200 and f'action="{pfx}/https/portal.example.com/pay"' in page
    st, _, paid = pcall(
        r, "POST", f"{pfx}/https/portal.example.com/pay",
        raw="card=4111111111111111&cvc=123&exp=12/29",
        extra_env={"CONTENT_TYPE": "application/x-www-form-urlencoded"},
    )
    assert st == 200 and "Paid" in paid
    assert r.saved_signins() == []
    assert "4111111111111111" not in fs.files.get(pyapi.SIGNIN_TRACE, "")

    # Case 2: payment provider host -> page still works through proxy, NEVER saved
    fs.seq[proxy_curl] = [
        (0, _http_resp("302 Found", [("Location", "https://checkout.stripe.com/c/pay/123")])),
        (0, _http_resp("200 OK", [("Content-Type", "text/html")], '<form method="post" action="/go"><input name="email"></form>')),
        (0, _http_resp("200 OK", [("Content-Type", "text/html")], "<h1>Done</h1>")),
    ]
    fs.seq[cap_cmd] = [(0, "<HTML>Success</HTML>\n200"), (0, "<HTML>Success</HTML>\n200")]
    st, _, start2 = call(r, "POST", "portal_start", {"uplink": "wifi"}, session=session, token=tok)
    start2_path, _, _, pfx2 = portal_parts(start2["url"])
    assert st == 200 and start2_path == f"{pfx2}/https/checkout.stripe.com/c/pay/123"
    assert pcall(r, "GET", start2["url"])[0] == 200
    st, _, _ = pcall(
        r, "POST", f"{pfx2}/https/checkout.stripe.com/go",
        raw="email=a@example.com",
        extra_env={"CONTENT_TYPE": "application/x-www-form-urlencoded"},
    )
    assert st == 200 and r.saved_signins() == []


def test_signin_forget_and_erase_and_trace_auth():
    p1 = pyapi.signin_path("KrisWorld")
    p2 = pyapi.signin_path("ACWiFi")
    r, fs = router(files={
        p1: json.dumps({"version": 1, "ssid": "KrisWorld", "saved_at": 100, "steps": []}),
        p2: json.dumps({"version": 1, "ssid": "ACWiFi", "saved_at": 200, "steps": []}),
        pyapi.SIGNIN_TRACE: json.dumps([{"kind": "probe", "ssid": "KrisWorld", "status": 200}]),
        pyapi.SIGNIN_STATE: json.dumps({"wifi:KrisWorld": {"fails": 2, "t": 100}}),
        pyapi.proxy_session_path("wifi"): json.dumps({"active": True, "expires_at": 9999999999}),
    })
    session = done(r, fs)
    tok = r.csrf(session)

    # unauthenticated & shared network cannot read signin-trace.json
    assert call(r, "GET", "signin-trace.json")[0] == 401
    assert call(r, "GET", "signin-trace.json", remote=f"{SHARED}.12")[0] == 403

    # sorted list without secrets
    st = r.state()
    assert [x["ssid"] for x in st["saved_signins"]] == ["ACWiFi", "KrisWorld"]

    # Forget removes only the chosen SSID
    status, _, _ = call(r, "POST", "forget_signin", {"ssid": "KrisWorld"}, session=session, token=tok)
    assert status == 200
    assert p1 not in fs.files and p2 in fs.files
    assert [x["ssid"] for x in r.saved_signins()] == ["ACWiFi"]

    # Erase Router removes all remaining sign-ins, traces, and proxy session
    status, _, _ = call(r, "POST", "erase", {}, session=session, token=tok)
    assert status == 200
    assert p2 not in fs.files
    assert pyapi.SIGNIN_TRACE not in fs.files
    assert pyapi.SIGNIN_STATE not in fs.files
    assert pyapi.proxy_session_path("wifi") not in fs.files
    assert r.saved_signins() == []


@python_only
def test_signin_real_https_krisflyer_proxy_e2e(tmp_path):
    """End-to-end test with real curl through the recording reverse proxy against a local HTTPS
    2-step airline portal (seat + last name -> switch device, rotating CSRF + cookie jar)."""
    import http.server
    import secrets as _sec
    import ssl as _ssl
    import threading
    import urllib.parse as _up

    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=portal.example.com", "-keyout", str(key), "-out", str(cert)],
        check=True, capture_output=True,
    )
    state = {"authed": False, "tokens": {}, "switch_tokens": {}, "auth_count": 0}

    class Portal(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path == "/hotspot-detect.html":
                if state["authed"]:
                    body = b"<HTML><BODY>Success</BODY></HTML>"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(302)
                self.send_header("Location", f"https://portal.example.com:{tls_port}/login")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            sid, csrf = _sec.token_hex(8), _sec.token_hex(12)
            state["tokens"][sid] = csrf
            body = (
                f'<!doctype html><html><head><title>KrisWorld</title></head><body>'
                f'<form method="post" action="/auth">'
                f'<input type="hidden" name="csrf_token" value="{csrf}">'
                f'<input name="seat"><input name="last_name"></form></body></html>'
            ).encode()
            self.send_response(200)
            self.send_header("Set-Cookie", f"kw_sid={sid}; Path=/")
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n).decode()
            f = {k: v[0] for k, v in _up.parse_qs(raw).items()}
            sid = ""
            for part in (self.headers.get("Cookie") or "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == "kw_sid":
                    sid = v
            if self.path == "/switch":
                exp_sw = state["switch_tokens"].pop(sid, None)
                if not exp_sw or f.get("switch_token") != exp_sw or f.get("confirm") != "yes":
                    self.send_response(403)
                    self.end_headers()
                    return
                state["authed"] = True
                state["auth_count"] += 1
                body = b"<h1>Connected</h1>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            expected = state["tokens"].pop(sid, None)
            if not expected or f.get("csrf_token") != expected or f.get("seat") != "14A" or f.get("last_name") != "Tan":
                self.send_response(403)
                self.end_headers()
                return
            sw = _sec.token_hex(12)
            state["switch_tokens"][sid] = sw
            body = (
                f'<!doctype html><form method="post" action="/switch">'
                f'<input type="hidden" name="switch_token" value="{sw}">'
                f'<input type="hidden" name="confirm" value="yes">'
                f'<button>Switch Device</button></form>'
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    http_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Portal)
    tls_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Portal)
    http_port, tls_port = http_srv.server_address[1], tls_srv.server_address[1]
    ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key))
    tls_srv.socket = ctx.wrap_socket(tls_srv.socket, server_side=True)
    for srv in (http_srv, tls_srv):
        threading.Thread(target=srv.serve_forever, daemon=True).start()

    class LocalCurlSys(pyapi.Sys):
        def __init__(self, root):
            self.root = root
            (root / "tmp").mkdir(parents=True, exist_ok=True)
            self.u = {"wireless.satmux_sta": "wifi-iface", "wireless.satmux_sta.ssid": "KrisWorld",
                      "wireless.satmux_sta.disabled": "0", pyapi.LAN_IP: "192.0.2.1"}
            self.logs = []

        def _map(self, p):
            return str(self.root / p.lstrip("/"))

        def read(self, path, default=None):
            return super().read(self._map(path), default)

        def write(self, path, text, mode=0o644):
            super().write(self._map(path), text, mode)

        def list_dir(self, path):
            return super().list_dir(self._map(path))

        def remove(self, path):
            super().remove(self._map(path))

        def spawn(self, args):
            pass

        def uci(self, *args):
            if args[0] == "get":
                return self.u.get(args[1])
            return ""

        def uci_show(self, config):
            return {}

        def _map_curl(self, args):
            mapped = [args[0], "--resolve", f"portal.example.com:{tls_port}:127.0.0.1"]
            i = 1
            while i < len(args):
                a = args[i]
                if a == "--interface":
                    i += 2
                    continue
                if a in ("-c", "-b") and i + 1 < len(args):
                    mapped += [a, self._map(args[i + 1])]
                    i += 2
                    continue
                if a == pyapi.SIGNIN_PROBE_URL:
                    mapped.append(f"http://127.0.0.1:{http_port}/hotspot-detect.html")
                else:
                    mapped.append(a)
                i += 1
            return mapped

        def run(self, args, input=None, timeout=20):
            if args[:2] == ["ubus", "call"] and args[2] == "network.interface.wwan":
                return 0, json.dumps({"l3_device": "lo", "up": True})
            if args[:2] == ["logger", "-t"]:
                self.logs.append(args[3])
                return 0, ""
            if args and args[0] == "curl":
                return super().run(self._map_curl(args), input=input, timeout=timeout)
            return 1, ""

        def run_bytes(self, args, input=None, timeout=20):
            if args and args[0] == "curl":
                return super().run_bytes(self._map_curl(args), input=input, timeout=timeout)
            rc, out = self.run(args, input=input, timeout=timeout)
            return rc, out.encode("utf-8")

    try:
        ls = LocalCurlSys(tmp_path / "fs")
        r = pyapi.Router(ls)
        # 1. Start proxy and walk real 2-step HTTPS airline portal through the proxy on portal.satmux.router
        start = r.act("portal_start", {"uplink": "wifi"})
        start_path, _, _, pfx = portal_parts(start["url"])
        assert start_path == f"{pfx}/https/portal.example.com:{tls_port}/login"
        st, hdrs, page1 = pyapi.handle(
            {"REQUEST_METHOD": "GET", "PATH_INFO": start_path, "REMOTE_ADDR": "192.0.2.23",
             "HTTP_HOST": pyapi.PORTAL_HOST}, "", router=r,
        )
        assert st == 200 and "Remember Sign-In" in page1 and "Set-Cookie" not in hdrs
        csrf = re.search(r'name="csrf_token" value="([^"]+)"', page1).group(1)
        st, _, page2 = pyapi.handle(
            {"REQUEST_METHOD": "POST", "PATH_INFO": f"{pfx}/https/portal.example.com:{tls_port}/auth",
             "REMOTE_ADDR": "192.0.2.23", "HTTP_HOST": pyapi.PORTAL_HOST,
             "CONTENT_TYPE": "application/x-www-form-urlencoded"},
            f"csrf_token={csrf}&seat=14A&last_name=Tan", router=r,
        )
        assert st == 200 and "Switch Device" in page2 and r.saved_signins() == []
        sw_tok = re.search(r'name="switch_token" value="([^"]+)"', page2).group(1)
        st, _, done_page = pyapi.handle(
            {"REQUEST_METHOD": "POST", "PATH_INFO": f"{pfx}/https/portal.example.com:{tls_port}/switch",
             "REMOTE_ADDR": "192.0.2.23", "HTTP_HOST": pyapi.PORTAL_HOST,
             "CONTENT_TYPE": "application/x-www-form-urlencoded"},
            f"switch_token={sw_tok}&confirm=yes", router=r,
        )
        assert st == 200 and "Connected" in done_page and state["auth_count"] == 1
        real_file = pathlib.Path(ls._map(pyapi.signin_path("KrisWorld")))
        assert real_file.exists() and (real_file.stat().st_mode & 0o777) == 0o600

        # 2. Expire session -> auto_signin replays both HTTPS steps with fresh CSRF & switch tokens
        state["authed"] = False
        r.auto_signin()
        assert state["authed"] is True and state["auth_count"] == 2
        assert ls.logs == ["signed in to KrisWorld", "signed in to KrisWorld"]
    finally:
        http_srv.shutdown()
        tls_srv.shutdown()


# ---------------------------------------------------------------- known plane Wi-Fi networks (BRIEF4)
PLANE_WIFI_JSON = (ROOT / "router/openwrt/satmux/files/usr/share/satmux/plane-wifi.json").read_text(encoding="utf-8")


def _scan_cmds(results_by_radio):
    """Build FakeSys cmds for ubus network.wireless status + iwinfo scan per radio."""
    wireless = {r: {"interfaces": [{"ifname": f"wlan_{r}", "config": {"mode": "sta"}}]} for r in results_by_radio}
    cmds = {"ubus call network.wireless status": (0, json.dumps(wireless))}
    for r, rows in results_by_radio.items():
        cmds[f'ubus call iwinfo scan {{"device": "wlan_{r}"}}'] = (0, json.dumps({"results": rows}))
    return cmds


def test_plane_wifi_data_file_covers_all_airlines_and_matching():
    assert len(PLANE_WIFI_JSON.encode("utf-8")) <= 16384
    entries = json.loads(PLANE_WIFI_JSON)
    assert isinstance(entries, list) and len(entries) >= 50
    airlines = {e["airline"] for e in entries}
    for must in (
        "Singapore Airlines", "Scoot", "Malaysia Airlines", "Thai Airways", "Garuda Indonesia",
        "AirAsia", "Qantas", "Jetstar", "Virgin Australia", "Air New Zealand",
        "Cathay Pacific", "EVA Air", "STARLUX Airlines", "ANA", "JAL",
        "Korean Air", "ZIPAIR Tokyo", "Emirates", "Qatar Airways", "Etihad Airways",
        "British Airways", "Lufthansa", "SWISS", "Austrian Airlines", "Eurowings",
        "Air France", "KLM", "Turkish Airlines", "Finnair",
        "United Airlines", "Delta Air Lines", "American Airlines",
        "Alaska Airlines", "Hawaiian Airlines", "JetBlue", "Air Canada",
        "JSX", "Aero", "flydubai",
    ):
        assert must in airlines, must
    r, _ = router(files={pyapi.PLANE_WIFI: PLANE_WIFI_JSON})
    # Exact (case-insensitive) and wildcard pattern matching
    assert r.plane_wifi("krisworld")["airline"] == "Singapore Airlines"
    assert r.plane_wifi("KrisWorld")["recipe"] == "sq-krisworld"
    assert r.plane_wifi("ACwifi")["airline"] == "Air Canada"
    assert r.plane_wifi("ANA-WiFi-Service3")["airline"] == "ANA"
    assert r.plane_wifi("JSX Free Starlink")["airline"] == "JSX"
    assert r.plane_wifi("flydubai-Starlink")["airline"] == "flydubai"
    assert r.plane_wifi("Hotel-Guest") is None
    # Intranet-only networks flagged properly
    for intra in ("ScootHub", "Garuda Entertainment", "Jetstar Entertainment+", "FREE airasia wifi"):
        m = r.plane_wifi(intra)
        assert m is not None and m["kind"] == "intranet-only", intra


def test_plane_auto_join_choice_open_strongest_and_usb_fallback():
    # Built-in Wi-Fi down: picks strongest OPEN internet plane SSID, skipping secure and intranet-only
    rows = [
        {"ssid": "ScootHub", "quality": 70, "quality_max": 70, "channel": 6, "encryption": {"enabled": False}},
        {"ssid": "KrisWorld", "quality": 68, "quality_max": 70, "channel": 6, "encryption": {"enabled": True}},
        {"ssid": "MHconnect", "quality": 40, "quality_max": 70, "channel": 6, "encryption": {"enabled": False}},
        {"ssid": "Qantas Free Wi-Fi", "quality": 60, "quality_max": 70, "channel": 6, "encryption": {"enabled": False}},
    ]
    r, fs = router(
        uci={"wireless.radio0.band": "2g", "wireless.radio1.band": "5g"},
        files={pyapi.PLANE_WIFI: PLANE_WIFI_JSON},
        cmds=_scan_cmds({"radio0": rows, "radio1": []}),
    )
    res = r.auto_join_plane()
    assert res == {"uplink": "wifi", "ssid": "Qantas Free Wi-Fi", "airline": "Qantas"}
    assert fs.u["wireless.satmux_sta.ssid"] == "Qantas Free Wi-Fi"
    assert fs.u["wireless.satmux_sta.encryption"] == "none"
    assert fs.u["wireless.satmux_sta.disabled"] == "0"
    assert pyapi.mac_ok(fs.u["wireless.satmux_sta.macaddr"])
    assert fs.u["satmux.main.sta_mac"] == fs.u["wireless.satmux_sta.macaddr"]
    # Auto-join does not pollute user's known_networks
    assert "Qantas Free Wi-Fi" not in r.known_networks()
    assert [pyapi.WIFI_RELOAD] in fs.spawned
    assert ["logger", "-t", "satmux", "joined plane Wi-Fi Qantas Free Wi-Fi (Qantas)"] in fs.ran

    # Calling again while still associating does not redundantly reload
    fs.spawned.clear()
    assert r.auto_join_plane() is None
    assert fs.spawned == []

    # Setting off -> never auto-joins
    r2, fs2 = router(
        uci={"satmux.main.join_plane": "0", "wireless.radio0.band": "2g"},
        files={pyapi.PLANE_WIFI: PLANE_WIFI_JSON},
        cmds=_scan_cmds({"radio0": rows}),
    )
    assert r2.auto_join_plane() is None
    assert "wireless.satmux_sta.ssid" not in fs2.u
    assert fs2.spawned == []

    # USB Wi-Fi fallback: built-in scan sees nothing, USB radio sees KrisWorld -> joins on wifi2
    usb_rows = [{"ssid": "KrisWorld", "quality": 55, "quality_max": 70, "channel": 6, "encryption": {"enabled": False}}]
    r3, fs3 = router(
        uci={"wireless.radio0.band": "2g", "wireless.radio2": "wifi-device", "wireless.radio2.path": "platform/usb/1-1"},
        files={pyapi.PLANE_WIFI: PLANE_WIFI_JSON},
        cmds=_scan_cmds({"radio0": [], "radio2": usb_rows}),
    )
    res3 = r3.auto_join_plane()
    assert res3 == {"uplink": "wifi2", "ssid": "KrisWorld", "airline": "Singapore Airlines"}
    assert fs3.u["wireless.satmux_sta2.ssid"] == "KrisWorld"
    assert fs3.u["wireless.satmux_sta2.network"] == "wwan2"
    assert fs3.u["wireless.radio2.disabled"] == "0"
    assert pyapi.mac_ok(fs3.u["wireless.satmux_sta2.macaddr"])

    # When built-in Wi-Fi is already up, does not auto-join
    r4, fs4 = router(
        uci={"wireless.satmux_sta": "wifi-iface", "wireless.satmux_sta.ssid": "Hotel-Guest"},
        files={pyapi.PLANE_WIFI: PLANE_WIFI_JSON},
        cmds={**_scan_cmds({"radio0": rows}),
              "ubus call network.interface.wwan status": (0, json.dumps({"up": True, "l3_device": "wlan0"}))},
    )
    assert r4.auto_join_plane() is None
    assert fs4.u["wireless.satmux_sta.ssid"] == "Hotel-Guest"


def test_plane_auto_join_skips_intranet_only_and_no_signin_loop():
    intra_rows = [
        {"ssid": "ScootHub", "quality": 70, "quality_max": 70, "channel": 6, "encryption": {"enabled": False}},
        {"ssid": "Garuda Entertainment", "quality": 65, "quality_max": 70, "channel": 6, "encryption": {"enabled": False}},
        {"ssid": "Jetstar Entertainment+", "quality": 60, "quality_max": 70, "channel": 6, "encryption": {"enabled": False}},
        {"ssid": "FREE airasia wifi", "quality": 55, "quality_max": 70, "channel": 6, "encryption": {"enabled": False}},
    ]
    r, fs = router(
        uci={"wireless.radio0.band": "2g"},
        files={pyapi.PLANE_WIFI: PLANE_WIFI_JSON},
        cmds=_scan_cmds({"radio0": intra_rows}),
    )
    assert r.auto_join_plane() is None
    assert "wireless.satmux_sta.ssid" not in fs.u
    assert fs.spawned == []

    # Connected to ScootHub (intranet-only): state is "intranet", airline is "Scoot", ZERO curl checks/replay
    rec = {"version": 1, "ssid": "ScootHub", "saved_at": 100, "entry_url": "http://example.com/",
           "steps": [{"method": "POST", "url": "http://example.com/auth", "fields": {"a": "b"}}]}
    r2, fs2 = router(
        uci={"satmux.main.setup_step": "4", "wireless.satmux_sta": "wifi-iface",
             "wireless.satmux_sta.ssid": "ScootHub", "wireless.satmux_sta.disabled": "0"},
        files={pyapi.PLANE_WIFI: PLANE_WIFI_JSON, pyapi.PROFILE: SRV_PROFILE,
               pyapi.signin_path("ScootHub"): json.dumps(rec),
               pyapi.STATUS: json.dumps({"time": 1_800_000_000, "carriers": 0})},
        cmds={"ubus call network.interface.wwan status": (0, json.dumps({"up": True, "l3_device": "wlan0"}))},
    )
    ups = r2.uplinks(fresh=True)
    w = next(u for u in ups if u["id"] == "wifi")
    assert w["state"] == "intranet"
    assert w["airline"] == "Scoot"
    assert w["plane_kind"] == "intranet-only"
    assert not any(cmd and cmd[0] == "curl" for cmd in fs2.ran)

    fs2.ran.clear()
    fs2.t += 60
    fs2.files[pyapi.STATUS] = json.dumps({"time": fs2.t, "carriers": 0})
    assert r2.watch() == "ok"
    # No captive check loop, no replay, no Can't Connect
    assert not any(cmd and cmd[0] == "curl" for cmd in fs2.ran)
    assert json.loads(fs2.files.get(pyapi.REACH, "{}")).get("state", "ok") == "ok"


def test_plane_auto_join_user_choice_and_known_network_win():
    rows = [
        {"ssid": "Hotel-Guest", "quality": 30, "quality_max": 70, "channel": 6, "encryption": {"enabled": True}},
        {"ssid": "KrisWorld", "quality": 68, "quality_max": 70, "channel": 6, "encryption": {"enabled": False}},
    ]
    # 1. Existing user choice on satmux_sta in range -> keeps Hotel-Guest
    r1, fs1 = router(
        uci={"wireless.radio0.band": "2g", "wireless.satmux_sta": "wifi-iface",
             "wireless.satmux_sta.ssid": "Hotel-Guest", "wireless.satmux_sta.disabled": "0"},
        files={pyapi.PLANE_WIFI: PLANE_WIFI_JSON},
        cmds=_scan_cmds({"radio0": rows}),
    )
    assert r1.auto_join_plane() is None
    assert fs1.u["wireless.satmux_sta.ssid"] == "Hotel-Guest"
    assert fs1.spawned == []

    # 2. Known network in range with join_known=1 -> user-joined known network wins over stronger plane Wi-Fi
    r2, fs2 = router(
        uci={"wireless.radio0.band": "2g", "satmux.main.join_known": "1",
             "satmux.net_hotel": "network", "satmux.net_hotel.ssid": "Hotel-Guest",
             "satmux.net_hotel.key": "hotel-pass-1"},
        files={pyapi.PLANE_WIFI: PLANE_WIFI_JSON},
        cmds=_scan_cmds({"radio0": rows}),
    )
    res2 = r2.auto_join_plane()
    assert res2 == {"uplink": "wifi", "ssid": "Hotel-Guest", "known": True}
    assert fs2.u["wireless.satmux_sta.ssid"] == "Hotel-Guest"
    assert fs2.u["wireless.satmux_sta.key"] == "hotel-pass-1"

    # 3. With join_known=0 and no active sta choice -> joins KrisWorld
    r3, fs3 = router(
        uci={"wireless.radio0.band": "2g", "satmux.main.join_known": "0",
             "satmux.net_hotel": "network", "satmux.net_hotel.ssid": "Hotel-Guest",
             "satmux.net_hotel.key": "hotel-pass-1"},
        files={pyapi.PLANE_WIFI: PLANE_WIFI_JSON},
        cmds=_scan_cmds({"radio0": rows}),
    )
    res3 = r3.auto_join_plane()
    assert res3 == {"uplink": "wifi", "ssid": "KrisWorld", "airline": "Singapore Airlines"}
    assert fs3.u["wireless.satmux_sta.ssid"] == "KrisWorld"

    # 4. Previous user network out of range -> joins plane Wi-Fi
    plane_only = [{"ssid": "KrisWorld", "quality": 60, "quality_max": 70, "channel": 6, "encryption": {"enabled": False}}]
    r4, fs4 = router(
        uci={"wireless.radio0.band": "2g", "wireless.satmux_sta": "wifi-iface",
             "wireless.satmux_sta.ssid": "HomeWiFi", "wireless.satmux_sta.disabled": "0",
             "satmux.net_home": "network", "satmux.net_home.ssid": "HomeWiFi", "satmux.net_home.key": "home-pass-1"},
        files={pyapi.PLANE_WIFI: PLANE_WIFI_JSON},
        cmds=_scan_cmds({"radio0": plane_only}),
    )
    res4 = r4.auto_join_plane()
    assert res4 == {"uplink": "wifi", "ssid": "KrisWorld", "airline": "Singapore Airlines"}
    assert fs4.u["wireless.satmux_sta.ssid"] == "KrisWorld"


def test_plane_airline_label_in_state_scan_and_ui():
    rows = [
        {"ssid": "KrisWorld", "quality": 65, "quality_max": 70, "channel": 6, "encryption": {"enabled": False}},
        {"ssid": "ScootHub", "quality": 55, "quality_max": 70, "channel": 6, "encryption": {"enabled": False}},
        {"ssid": "Hotel-Guest", "quality": 40, "quality_max": 70, "channel": 6, "encryption": {"enabled": True}},
    ]
    r, fs = router(
        uci={"wireless.satmux_sta": "wifi-iface", "wireless.satmux_sta.ssid": "KrisWorld",
             "wireless.satmux_sta.disabled": "0"},
        files={pyapi.PLANE_WIFI: PLANE_WIFI_JSON},
        cmds={**_scan_cmds({"radio0": rows}),
              "ubus call network.interface.wwan status": (0, json.dumps({"up": True, "l3_device": "wlan0"})),
              "curl -s --interface wlan0": (0, "<HTML>Success</HTML>\n200")},
    )
    st = r.state()
    w = next(u for u in st["uplinks"] if u["id"] == "wifi")
    assert w["ssid"] == "KrisWorld" and w["airline"] == "Singapore Airlines" and w["plane_kind"] == "internet"
    assert st["settings"]["join_plane"] is True
    scanned = {n["ssid"]: n for n in r.scan("wifi")["networks"]}
    assert scanned["KrisWorld"]["airline"] == "Singapore Airlines" and scanned["KrisWorld"]["plane_kind"] == "internet"
    assert scanned["ScootHub"]["airline"] == "Scoot" and scanned["ScootHub"]["plane_kind"] == "intranet-only"
    assert "airline" not in scanned["Hotel-Guest"]

    # Toggle join_plane off via settings action
    session = done(r, fs)
    tok = r.csrf(session)
    code, _, _ = call(r, "POST", "settings", {"join_plane": False}, session=session, token=tok)
    assert code == 200 and r.state()["settings"]["join_plane"] is False

    # UI strings present and Apple-like
    app_js = (ROOT / "router/openwrt/satmux/files/www/satmux/app.js").read_text(encoding="utf-8")
    assert "Join Plane Wi-Fi Automatically" in app_js
    assert "No Internet on This Plane" in app_js
    assert "wifiLabel(" in app_js


def test_plane_satellite_gap_backoff_no_replay_no_cant_connect():
    rec = {
        "version": 1, "ssid": "KrisWorld", "saved_at": 1_800_000_000,
        "entry_url": "https://portal.example.com/login",
        "steps": [{"method": "POST", "url": "https://portal.example.com/auth",
                   "refresh_url": "https://portal.example.com/login",
                   "content_type": "form", "csrf_header": "",
                   "fields": {"seat": "14A", "last_name": "Tan"},
                   "hidden_names": ["csrf_token"], "secret_names": []}],
    }
    r, fs = router(
        uci={"satmux.main.setup_step": "4", "wireless.satmux_sta": "wifi-iface",
             "wireless.satmux_sta.ssid": "KrisWorld", "wireless.satmux_sta.disabled": "0"},
        files={pyapi.PLANE_WIFI: PLANE_WIFI_JSON, pyapi.PROFILE: SRV_PROFILE,
               pyapi.signin_path("KrisWorld"): json.dumps(rec),
               pyapi.REACH: json.dumps({"state": "ok", "zero_since": 1_800_000_000 - 120}),
               pyapi.STATUS: json.dumps({"time": 1_800_000_000, "carriers": 0})},
        cmds={"ubus call network.interface.wwan status": (0, json.dumps({"up": True, "l3_device": "wlan0"})),
              "curl -s --interface wlan0": (28, "\n000")},
    )
    t0 = fs.t
    # Tick 1: probe times out with no portal redirect -> satellite gap backoff (60s), no replay, no Can't Connect
    assert r.watch() == "ok"
    pst = json.loads(fs.files[pyapi.PLANE_STATE])["wifi:KrisWorld"]
    assert pst["gap_fails"] == 1 and pst["next_probe_at"] == int(t0) + 60
    assert json.loads(fs.files[pyapi.REACH]) == {"state": "ok"}
    assert r.portal_state() == "off"
    assert pyapi.SIGNIN_TRACE not in fs.files  # no replay attempted

    # Tick 2 at +30s (inside backoff): ZERO curl calls on watch() or uplinks(fresh=True)
    fs.ran.clear()
    fs.t = t0 + 30
    fs.files[pyapi.STATUS] = json.dumps({"time": fs.t, "carriers": 0})
    assert r.watch() == "ok"
    w = next(u for u in r.uplinks(fresh=True) if u["id"] == "wifi")
    assert w["state"] == "down" and w.get("satellite_gap") is True
    assert not any(cmd and cmd[0] == "curl" for cmd in fs.ran)

    # Tick 3 at +60s (backoff elapsed): probes once -> still timeout -> backoff doubles to 120s
    fs.ran.clear()
    fs.t = t0 + 60
    fs.files[pyapi.STATUS] = json.dumps({"time": fs.t, "carriers": 0})
    assert r.watch() == "ok"
    pst = json.loads(fs.files[pyapi.PLANE_STATE])["wifi:KrisWorld"]
    assert pst["gap_fails"] == 2 and pst["next_probe_at"] == int(t0) + 60 + 120
    assert sum(1 for cmd in fs.ran if cmd and cmd[0] == "curl") == 1

    # Tick 4 at +120s (inside 120s backoff): ZERO curl calls
    fs.ran.clear()
    fs.t = t0 + 120
    fs.files[pyapi.STATUS] = json.dumps({"time": fs.t, "carriers": 0})
    assert r.watch() == "ok"
    assert not any(cmd and cmd[0] == "curl" for cmd in fs.ran)

    # Tick 5 at +180s (backoff elapsed): probes answer online -> gap clears!
    fs.ran.clear()
    fs.t = t0 + 180
    fs.files[pyapi.STATUS] = json.dumps({"time": fs.t, "carriers": 3})
    fs.cmds["curl -s --interface wlan0"] = (0, "<HTML>Success</HTML>\n200")
    assert r.watch() == "ok"
    pst = json.loads(fs.files[pyapi.PLANE_STATE])["wifi:KrisWorld"]
    assert pst["gap_fails"] == 0 and pst["next_probe_at"] == 0


def test_plane_keepalive_scheduling_and_recipe_interval():
    # KrisWorld (default 240s keepalive)
    r, fs = router(
        uci={"satmux.main.setup_step": "4", "wireless.satmux_sta": "wifi-iface",
             "wireless.satmux_sta.ssid": "KrisWorld", "wireless.satmux_sta.disabled": "0"},
        files={pyapi.PLANE_WIFI: PLANE_WIFI_JSON,
               pyapi.STATUS: json.dumps({"time": 1_800_000_000, "carriers": 3})},
        cmds={"ubus call network.interface.wwan status": (0, json.dumps({"up": True, "l3_device": "wlan0"})),
              "curl -s --interface wlan0": (0, "<HTML>Success</HTML>\n200"),
              "curl -s -I -o /dev/null --interface wlan0": (0, "")},
    )
    t0 = fs.t
    r.watch()
    assert json.loads(fs.files[pyapi.PLANE_STATE])["wifi:KrisWorld"]["keepalive_at"] == int(t0)
    assert not any(pyapi.PLANE_KEEPALIVE_URL in cmd for cmd in fs.ran)

    # +180s (< 240s): no keepalive yet
    fs.ran.clear()
    fs.t = t0 + 180
    fs.files[pyapi.STATUS] = json.dumps({"time": fs.t, "carriers": 3})
    r.watch()
    assert not any(pyapi.PLANE_KEEPALIVE_URL in cmd for cmd in fs.ran)

    # +240s: keepalive sent!
    fs.ran.clear()
    fs.t = t0 + 240
    fs.files[pyapi.STATUS] = json.dumps({"time": fs.t, "carriers": 3})
    r.watch()
    assert any(cmd[:4] == ["curl", "-s", "-I", "-o"] and pyapi.PLANE_KEEPALIVE_URL in cmd for cmd in fs.ran)
    assert json.loads(fs.files[pyapi.PLANE_STATE])["wifi:KrisWorld"]["keepalive_at"] == int(t0) + 240

    # +300s (60s after keepalive): not sent again yet
    fs.ran.clear()
    fs.t = t0 + 300
    fs.files[pyapi.STATUS] = json.dumps({"time": fs.t, "carriers": 3})
    r.watch()
    assert not any(pyapi.PLANE_KEEPALIVE_URL in cmd for cmd in fs.ran)

    # Telekom_FlyNet (recipe lh-flynet -> 180s keepalive to defeat 15-min idle cutoff)
    r2, fs2 = router(
        uci={"satmux.main.setup_step": "4", "wireless.satmux_sta": "wifi-iface",
             "wireless.satmux_sta.ssid": "Telekom_FlyNet", "wireless.satmux_sta.disabled": "0"},
        files={pyapi.PLANE_WIFI: PLANE_WIFI_JSON,
               pyapi.STATUS: json.dumps({"time": 1_800_000_000, "carriers": 3})},
        cmds={"ubus call network.interface.wwan status": (0, json.dumps({"up": True, "l3_device": "wlan0"})),
              "curl -s --interface wlan0": (0, "<HTML>Success</HTML>\n200"),
              "curl -s -I -o /dev/null --interface wlan0": (0, "")},
    )
    r2.watch()
    fs2.ran.clear()
    fs2.t += 180
    fs2.files[pyapi.STATUS] = json.dumps({"time": fs2.t, "carriers": 3})
    r2.watch()
    assert any(pyapi.PLANE_KEEPALIVE_URL in cmd for cmd in fs2.ran)


def test_plane_replay_picks_recipe_and_portal_hint_from_file():
    # Saved sign-in for KrisWorld with generic entry_url and trailing whitespace on surname.
    # Recipe sq-krisworld + portal hint kw.sq.com from plane-wifi.json should probe http://kw.sq.com/,
    # trim surname to "Tan", preserve password verbatim, and log recipe="sq-krisworld" in trace.
    rec = {
        "version": 1, "ssid": "KrisWorld", "saved_at": 1_800_000_000,
        "entry_url": pyapi.SIGNIN_PROBE_URL,
        "steps": [{
            "method": "POST", "url": "https://kw.sq.com/auth",
            "refresh_url": pyapi.SIGNIN_PROBE_URL,
            "content_type": "form", "csrf_header": "",
            "fields": {"seat": " 14A ", "last_name": "Tan  ", "password": " pw "},
            "hidden_names": ["csrf_token"], "secret_names": ["password"],
        }],
    }
    form_html = (
        '<form action="https://kw.sq.com/auth" method="post">'
        '<input type="hidden" name="csrf_token" value="fresh-tok-99">'
        '<input name="seat"><input name="last_name"><input name="password" type="password">'
        '</form>\n200\nhttps://kw.sq.com/login'
    )
    r, fs = router(
        uci={"satmux.main.setup_step": "4", "wireless.satmux_sta": "wifi-iface",
             "wireless.satmux_sta.ssid": "KrisWorld", "wireless.satmux_sta.disabled": "0"},
        files={pyapi.PLANE_WIFI: PLANE_WIFI_JSON,
               pyapi.signin_path("KrisWorld"): json.dumps(rec),
               pyapi.STATUS: json.dumps({"time": 1_800_000_000, "carriers": 0})},
        cmds={"ubus call network.interface.wwan status": (0, json.dumps({"up": True, "l3_device": "wlan0"}))},
    )
    fs.seq["curl -s --interface wlan0"] = [
        (0, "\n302"),                          # watch -> plane_maintain sees portal
        (0, "<HTML>Success</HTML>\n200"),      # post-replay captive check passes
        (0, "<HTML>Success</HTML>\n200"),      # sync_portal check
    ]
    fs.cmds["curl -s -k -L --max-redirs 8 --proto =http,https --proto-redir =http,https --interface wlan0 --max-time 12"] = (0, form_html)
    fs.cmds["curl -s -k -L --max-redirs 8 --proto =http,https --proto-redir =http,https --interface wlan0 --max-time 15"] = (0, "OK\n200\nhttps://kw.sq.com/done")

    r.watch()
    # Replay GET probed the portal hint http://kw.sq.com/ first
    get_cmds = [c for c in fs.ran if "--max-time" in c and "12" in c]
    assert get_cmds and get_cmds[0][-1] == "http://kw.sq.com/"
    # Replay POST trimmed non-secret fields (seat, last_name) while keeping password verbatim
    post_idx = next(i for i, c in enumerate(fs.ran) if "--data-binary" in c)
    post_body = fs.ran_inputs[post_idx]
    assert "seat=14A" in post_body and "last_name=Tan" in post_body and "Tan++" not in post_body
    assert "password=+pw+" in post_body and "csrf_token=fresh-tok-99" in post_body
    # Trace records the recipe id picked from plane-wifi.json and never leaks secret values
    trace = json.loads(r.signin_trace_json())
    assert any(e.get("kind") == "replay" and e.get("recipe") == "sq-krisworld" for e in trace)
    assert any(e.get("kind") == "replay_result" and e.get("recipe") == "sq-krisworld" and e.get("result") == "online" for e in trace)
    assert "pw" not in r.signin_trace_json()
    assert ["logger", "-t", "satmux", "signed in to KrisWorld"] in fs.ran


@pytest.mark.skipif(not RUST, reason="compares the Rust API with routerapi.py")
def test_rust_plane_wifi_like_python():
    out = []
    rows = [
        {"ssid": "ScootHub", "quality": 70, "quality_max": 70, "channel": 6, "encryption": {"enabled": False}},
        {"ssid": "KrisWorld", "quality": 60, "quality_max": 70, "channel": 6, "encryption": {"enabled": False}},
    ]
    for mod in (pyapi, api):
        fs = FakeSys(
            uci={pyapi.LAN_IP: "192.0.2.1", pyapi.DHCP_START: "100", pyapi.DHCP_LIMIT: "150",
                 "satmux.main.setup_step": "4", "wireless.radio0": "wifi-device", "wireless.radio0.band": "2g",
                 "wireless.radio1": "wifi-device", "wireless.radio1.band": "5g"},
            files={"/proc/gl-hw-info/device_sn": "MG13A2K07Q3D\n", "/usr/share/satmux/VERSION": "0.8.0\n",
                   pyapi.PLANE_WIFI: PLANE_WIFI_JSON,
                   pyapi.STATUS: json.dumps({"time": 1_800_000_000, "carriers": 0})},
            cmds=_scan_cmds({"radio0": rows, "radio1": []}),
        )
        r = mod.Router(fs)
        # 1. Auto-join KrisWorld (skips ScootHub)
        jres = r.auto_join_plane()
        # 2. Bring wwan up -> satellite gap on timeout -> backoff -> online + keepalive
        fs.cmds["ubus call network.interface.wwan status"] = (0, json.dumps({"up": True, "l3_device": "wlan0"}))
        fs.cmds["curl -s --interface wlan0"] = (28, "\n000")
        fs.cmds["curl -s -I -o /dev/null --interface wlan0"] = (0, "")
        w1 = r.watch()
        u_gap = r.uplinks(fresh=True)
        fs.t += 60
        fs.cmds["curl -s --interface wlan0"] = (0, "<HTML>Success</HTML>\n200")
        fs.files[pyapi.STATUS] = json.dumps({"time": fs.t, "carriers": 3})
        w2 = r.watch()
        fs.t += 240
        fs.files[pyapi.STATUS] = json.dumps({"time": fs.t, "carriers": 3})
        w3 = r.watch()
        out.append((jres, w1, u_gap, w2, w3, fs.u, fs.files, fs.ran, fs.spawned))
    assert out[0] == out[1]


# ---------------------------------------------------------------- discreet Wi-Fi options (BRIEF 5)
def test_name_presets_list_and_first_name():
    r, fs = busy_router(api)
    sess = done(r, fs)
    st = r.state()
    base = st["name_presets"]
    assert len(base) == 3
    assert base[0] == "Pixel 9" and base[1] == "Galaxy S24"
    assert re.fullmatch(r"AndroidAP_\d{4}", base[2])
    assert r.name_presets() == base
    assert r.name_presets("") == base
    assert r.name_presets("   ") == base
    with_name = r.name_presets("Alex")
    assert with_name == base + ["Alex’s iPhone"]
    assert r.name_presets("  Sam  ") == base + ["Sam’s iPhone"]
    # Long first name stays within 27 UTF-8 bytes so it fits both main and second networks
    long_list = r.name_presets("AlexandriaMaximilian")
    assert len(long_list) == 4 and long_list[3].endswith("’s iPhone")
    assert len(long_list[3].encode("utf-8")) <= 27
    # HTTP endpoint GET /name_presets (with and without first_name)
    code, _, body = call(r, "GET", "name_presets", session=sess)
    assert code == 200 and body == {"presets": base}
    code, _, body = call(r, "GET", "name_presets", query="first_name=Alex", session=sess)
    assert code == 200 and body == {"presets": base + ["Alex’s iPhone"]}
    # Different router serial produces a different deterministic AndroidAP suffix
    r2, _ = router(files={"/proc/gl-hw-info/device_sn": "MG13A2K99ZZZ\n"})
    assert r2.name_presets()[2] != base[2] and re.fullmatch(r"AndroidAP_\d{4}", r2.name_presets()[2])


def test_hide_network_name_per_network():
    r, fs = second_network()
    st = r.state()
    assert st["networks"]["home"]["hidden"] is False and st["networks"]["shared"]["hidden"] is False
    # Hide main network only (no ssid/pass required)
    fs.spawned.clear()
    r.act("network", {"net": "home", "hidden": True})
    assert fs.u["wireless.satmux_home_radio0.hidden"] == "1"
    assert fs.u["wireless.satmux_home_radio1.hidden"] == "1"
    assert "wireless.satmux_shared_radio0.hidden" not in fs.u
    assert fs.spawned == [[api.WIFI_RELOAD]]
    st = r.state()
    assert st["networks"]["home"]["hidden"] is True and st["networks"]["shared"]["hidden"] is False
    assert st["networks"]["home"]["ssid"] == "Home"
    # Hide second network without disturbing its follows-exit state
    r.act("shared_exit", {"exit": PARENTS})
    assert r.state()["networks"]["shared"]["custom_name"] is False
    r.act("network", {"net": "shared", "hidden": True})
    assert fs.u["wireless.satmux_shared_radio0.hidden"] == "1"
    assert fs.u["wireless.satmux_shared_radio1.hidden"] == "1"
    st = r.state()
    assert st["networks"]["shared"]["hidden"] is True and st["networks"]["shared"]["custom_name"] is False
    # Unhide main network while second stays hidden
    r.act("network", {"net": "home", "hidden": False})
    assert fs.u["wireless.satmux_home_radio0.hidden"] == "0"
    assert fs.u["wireless.satmux_home_radio1.hidden"] == "0"
    st = r.state()
    assert st["networks"]["home"]["hidden"] is False and st["networks"]["shared"]["hidden"] is True
    # Combined rename + hidden in one request
    r.act("network", {"net": "home", "ssid": "Pixel 9", "hidden": True})
    assert fs.u["wireless.satmux_home_radio1.ssid"] == "Pixel 9"
    assert fs.u["wireless.satmux_home_radio1.hidden"] == "1"
    assert fs.u["wireless.satmux_shared_radio1.ssid"] == "Pixel 9-parents-house"


def test_name_preset_turns_off_follows_exit_on_second_network():
    r, fs = second_network()
    r.act("shared_exit", {"exit": PARENTS})
    assert r.state()["networks"]["shared"]["ssid"] == "Home-parents-house"
    assert r.state()["networks"]["shared"]["custom_name"] is False
    preset = r.name_presets("Alex")[3]  # "Alex’s iPhone"
    r.act("network", {"net": "shared", "ssid": preset})
    assert fs.u["wireless.satmux_shared_radio1.ssid"] == "Alex’s iPhone"
    assert fs.u["satmux.shared.custom_name"] == "1"
    assert r.state()["networks"]["shared"]["custom_name"] is True
    # Subsequent exit and main network changes do not overwrite the chosen preset
    r.act("shared_exit", {"exit": "home"})
    r.act("network", {"net": "home", "ssid": "Pixel 9"})
    assert fs.u["wireless.satmux_shared_radio1.ssid"] == "Alex’s iPhone"
    # Picking the followed name again re-enables follows-exit
    r.act("network", {"net": "shared", "ssid": "Pixel 9-home"})
    assert fs.u["satmux.shared.custom_name"] == "0"
    r.act("shared_exit", {"exit": PARENTS})
    assert fs.u["wireless.satmux_shared_radio1.ssid"] == "Pixel 9-parents-house"


def test_wifi_range_short_and_normal_round_trip():
    r, fs = second_network()
    fs.u["wireless.radio0.band"], fs.u["wireless.radio1.band"] = "2g", "5g"
    r.act("shared", {"enabled": True})
    assert r.state()["settings"]["wifi_range"] == "normal"
    with pytest.raises(api.ApiError, match="Unknown Wi-Fi range."):
        r.act("settings", {"wifi_range": "ultra"})

    # Case 1: uplink on 5 GHz (radio1) -> Normal runs APs on 2.4 GHz (radio0)
    fs.u["wireless.satmux_sta.device"] = "radio1"
    fs.u["wireless.satmux_sta.ssid"] = "Hotel5G"
    fs.u["wireless.satmux_sta.disabled"] = "0"
    r.place_aps("radio1")
    assert fs.u["wireless.satmux_home_radio0.disabled"] == "0"
    assert fs.u["wireless.satmux_shared_radio0.disabled"] == "0"
    assert fs.u["wireless.satmux_home_radio1.disabled"] == "1"
    assert fs.u["wireless.radio0.txpower"] == str(api.AP_TXPOWER)
    assert "wireless.radio1.txpower" not in fs.u

    # Short with the uplink on 5 GHz: our networks stay off the uplink's radio (it keeps full power)
    # and run on 2.4 GHz at low power, persisted in uci
    fs.spawned.clear()
    fs.cmds['ubus call iwinfo txpowerlist {"device": "radio0"}'] = (1, "")
    r.act("settings", {"wifi_range": "short"})
    assert fs.u["satmux.main.wifi_range"] == "short"
    assert r.state()["settings"]["wifi_range"] == "short"
    assert fs.spawned == [[api.WIFI_RELOAD]]
    assert fs.u["wireless.satmux_home_radio0.disabled"] == "0"
    assert fs.u["wireless.satmux_shared_radio0.disabled"] == "0"
    assert fs.u["wireless.satmux_home_radio1.disabled"] == "1"
    assert fs.u["wireless.satmux_shared_radio1.disabled"] == "1"
    assert fs.u["wireless.radio0.txpower"] == str(api.AP_TXPOWER_SHORT)
    assert "wireless.radio1.txpower" not in fs.u

    # Round-trip back to Normal: restores 2.4 GHz APs and Normal txpower
    fs.spawned.clear()
    r.act("settings", {"wifi_range": "normal"})
    assert fs.u["satmux.main.wifi_range"] == "normal"
    assert r.state()["settings"]["wifi_range"] == "normal"
    assert fs.spawned == [[api.WIFI_RELOAD]]
    assert fs.u["wireless.satmux_home_radio0.disabled"] == "0"
    assert fs.u["wireless.satmux_shared_radio0.disabled"] == "0"
    assert fs.u["wireless.satmux_home_radio1.disabled"] == "1"
    assert fs.u["wireless.satmux_shared_radio1.disabled"] == "1"
    assert fs.u["wireless.radio0.txpower"] == str(api.AP_TXPOWER)
    assert "wireless.radio1.txpower" not in fs.u

    # Case 2: uplink on 2.4 GHz (radio0) -> 2.4 GHz station stays enabled at full power while Short
    fs.u["wireless.satmux_sta.device"] = "radio0"
    fs.u["wireless.satmux_sta.ssid"] = "Cabin2G"
    fs.u["wireless.satmux_sta.disabled"] = "0"
    r.act("settings", {"wifi_range": "short"})
    assert fs.u["wireless.satmux_sta.disabled"] == "0"
    assert fs.u["wireless.satmux_home_radio0.disabled"] == "1"
    assert fs.u["wireless.satmux_shared_radio0.disabled"] == "1"
    assert fs.u["wireless.satmux_home_radio1.disabled"] == "0"
    assert fs.u["wireless.satmux_shared_radio1.disabled"] == "0"
    assert fs.u["wireless.radio1.txpower"] == str(api.AP_TXPOWER_SHORT)
    assert "wireless.radio0.txpower" not in fs.u
    # Back to Normal restores Normal txpower on 5 GHz AP
    r.act("settings", {"wifi_range": "normal"})
    assert fs.u["wireless.radio1.txpower"] == str(api.AP_TXPOWER)
    assert "wireless.radio0.txpower" not in fs.u


def test_wifi_range_short_keeps_the_uplink_at_full_power():
    r, fs = second_network()
    fs.u["wireless.radio0.band"], fs.u["wireless.radio1.band"] = "2g", "5g"
    fs.u["wireless.satmux_sta.device"], fs.u["wireless.satmux_sta.ssid"] = "radio1", "Cabin"
    fs.u["wireless.radio1.txpower"] = "12"
    r.act("settings", {"wifi_range": "short"})
    assert fs.u["wireless.satmux_home_radio1.disabled"] == "1"
    assert fs.u["wireless.satmux_home_radio0.disabled"] == "0"
    assert fs.u["wireless.radio0.txpower"] == str(api.AP_TXPOWER_SHORT)
    assert "wireless.radio1.txpower" not in fs.u


def test_wifi_range_txpower_clamping_to_hardware_limits():
    cases = [
        ([{"dbm": 0}, {"dbm": 1}, {"dbm": 4}, {"dbm": 12}, {"dbm": 20}], 4),
        ([{"dbm": 0}, {"dbm": 6}, {"dbm": 9}, {"dbm": 15}], 6),      # clamped up to hardware min (skips 0)
        ([{"dbm": 0}, {"dbm": 1}, {"dbm": 2}, {"dbm": 3}], 3),       # clamped down to hardware max
        ([{"dbm": 0}, {"dbm": 3}, {"dbm": 6}, {"dbm": 10}], 3),      # nearest supported non-zero
    ]
    for rows, want in cases:
        r, fs = second_network()
        fs.u["wireless.radio0.band"], fs.u["wireless.radio1.band"] = "2g", "5g"
        fs.cmds['ubus call iwinfo txpowerlist {"device": "radio1"}'] = (0, json.dumps({"results": rows}))
        r.act("settings", {"wifi_range": "short"})
        assert fs.u["wireless.radio1.txpower"] == str(want), rows
    # Fallback when iwinfo txpowerlist fails
    r, fs = second_network()
    fs.u["wireless.radio0.band"], fs.u["wireless.radio1.band"] = "2g", "5g"
    fs.cmds['ubus call iwinfo txpowerlist {"device": "radio1"}'] = (1, "")
    r.act("settings", {"wifi_range": "short"})
    assert fs.u["wireless.radio1.txpower"] == str(api.AP_TXPOWER_SHORT)


def test_apply_wifi_range_boot_sync():
    # Fresh router (before setup): untouched
    r0, fs0 = router()
    assert r0.apply_wifi_range() is False and fs0.spawned == []
    # Configured router whose uci wifi_range=short drifted from wireless
    r, fs = second_network()
    fs.u["wireless.radio0.band"], fs.u["wireless.radio1.band"] = "2g", "5g"
    fs.u["satmux.main.wifi_range"] = "short"
    fs.spawned.clear()
    assert r.apply_wifi_range() is True
    assert fs.u["wireless.radio1.txpower"] == str(api.AP_TXPOWER_SHORT)
    assert fs.spawned == [[api.WIFI_RELOAD]]
    # Already in sync: idempotent no-op
    fs.spawned.clear()
    assert r.apply_wifi_range() is False and fs.spawned == []


@pytest.mark.skipif(not RUST, reason="compares the Rust API with routerapi.py")
def test_rust_discreet_wifi_like_python():
    out = []
    for mod in (pyapi, api):
        r, fs = busy_router(mod)
        for n in ("home", "shared"):
            fs.u[f"wireless.satmux_{n}_radio1"] = "wifi-iface"
        fs.u["wireless.radio0.band"], fs.u["wireless.radio1.band"] = "2g", "5g"
        fs.files[pyapi.PROFILE] = SRV_PROFILE
        fs.cmds['ubus call iwinfo txpowerlist {"device": "radio1"}'] = (
            0, json.dumps({"results": [{"dbm": 0}, {"dbm": 6}, {"dbm": 12}, {"dbm": 18}]}),
        )
        p0 = r.name_presets()
        p1 = r.name_presets("Alex")
        r.act("network", {"net": "home", "hidden": True})
        r.act("network", {"net": "shared", "ssid": p1[3], "hidden": True})
        r.act("settings", {"wifi_range": "short"})
        st_short = r.state()
        r.act("settings", {"wifi_range": "normal"})
        st_norm = r.state()
        out.append((p0, p1, st_short, st_norm, fs.u, fs.ran, fs.spawned))
    assert out[0] == out[1]
