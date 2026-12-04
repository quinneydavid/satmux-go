"""Packet mode through a real kernel TUN device with NAT (the path the iOS / macOS apps use).

Needs root (or passwordless sudo), /dev/net/tun and internet access, so it only runs when
SATMUX_ROOT_TESTS=1. It creates the interface smxtest0 on 10.199.0.0/24 and removes its NAT
rules afterwards (net.ipv4.ip_forward stays 1)."""
import asyncio
import json
import os
import shutil
import struct
import subprocess
import urllib.request

import pytest

from conftest import Relay
from wire import FT, Carrier, enc, icmp_echo, tcp_syn, udp_packet

pytestmark = pytest.mark.skipif(
    os.environ.get("SATMUX_ROOT_TESTS") != "1" or not os.path.exists("/dev/net/tun"),
    reason="set SATMUX_ROOT_TESTS=1 (needs root/sudo, /dev/net/tun, internet)")

NET, DEV = "10.199.0.0/24", "smxtest0"


def sudo():
    return [] if os.geteuid() == 0 else ["sudo", "-n"]


@pytest.fixture
def tun_relay(certdir, tmp_path, monkeypatch):
    real_popen = subprocess.Popen

    def popen(cmd, *a, **kw):
        return real_popen(sudo() + cmd, *a, **kw)
    monkeypatch.setattr(subprocess, "Popen", popen)
    r = Relay(certdir, tmp_path, ["--tun", "--tun-name", DEV, "--tun-net", NET, "--tun-dns", "1.1.1.1"])
    monkeypatch.setattr(subprocess, "Popen", real_popen)
    yield r
    r.stop()
    ipt = shutil.which("iptables") or "iptables"
    for rule in (["-t", "nat", "-D", "POSTROUTING", "-s", NET, "!", "-o", DEV, "-j", "MASQUERADE"],
                 ["-t", "mangle", "-D", "FORWARD", "-i", DEV, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN",
                  "-j", "TCPMSS", "--clamp-mss-to-pmtu"],
                 ["-t", "filter", "-D", "FORWARD", "-i", DEV, "-j", "ACCEPT"],
                 ["-t", "filter", "-D", "FORWARD", "-o", DEV, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED",
                  "-j", "ACCEPT"],
                 ["-D", "INPUT", "-i", DEV, "-p", "tcp", "--dport", str(r.health), "-j", "ACCEPT"],
                 ["-D", "INPUT", "-i", DEV, "-p", "icmp", "--icmp-type", "echo-request", "-j", "ACCEPT"],
                 ["-D", "INPUT", "-i", DEV, "-j", "DROP"]):
        subprocess.run(sudo() + [ipt, "-w"] + rule, capture_output=True)


def dns_query(name):
    q = struct.pack("!HHHHHH", 0x5A5A, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode()
    return q + b"\x00\x00\x01\x00\x01"


def test_real_tun_gateway_ping_and_dns_through_nat(tun_relay):
    r = tun_relay

    async def go():
        c = await Carrier.connect("127.0.0.1", r.port, r.psk, flags=1)
        c.send(enc(FT["TUN_OPEN"], 0, b"{}"))
        cfg = json.loads((await c.recv_type(FT["TUN_CONFIG"]))[1])
        me = bytes(int(x) for x in cfg["ipv4"].split("."))
        # the stats page is served on the TUN gateway for packet-mode clients
        assert cfg["stats_url"] == f"http://10.199.0.1:{r.health}/"
        page = await asyncio.to_thread(lambda: urllib.request.urlopen(cfg["stats_url"] + "healthz", timeout=3).read())
        assert page.startswith(b"ok ")
        # 1. the kernel answers a ping to the TUN gateway address
        c.send(enc(FT["IP"], 0, icmp_echo(me, bytes([10, 199, 0, 1]))))
        _, rep = await c.recv_type(FT["IP"], timeout=5)
        assert rep[9] == 1 and rep[20] == 0 and rep[12:16] == bytes([10, 199, 0, 1])
        # 2. a real DNS query leaves through NAT and the answer comes back to our address
        c.send(enc(FT["IP"], 0, udp_packet(me, bytes([1, 1, 1, 1]), 53000, 53, dns_query("example.com"))))
        _, rep = await c.recv_type(FT["IP"], timeout=8)
        assert rep[9] == 17 and rep[12:16] == bytes([1, 1, 1, 1]) and rep[16:20] == me
        assert struct.unpack("!H", rep[28:30])[0] == 0x5A5A
        c.close()
    asyncio.run(go())
    m = r.metrics()
    assert m["tun_packets_up"] == 2 and m["tun_packets_down"] == 2


def test_real_tun_clients_reach_only_ping_and_stats_on_the_relay_host(tun_relay):
    """A device key must not open SSH or other services on the relay host through the tunnel."""
    r = tun_relay
    gw = bytes([10, 199, 0, 1])

    async def go():
        c = await Carrier.connect("127.0.0.1", r.port, r.psk, flags=1)
        c.send(enc(FT["TUN_OPEN"], 0, b"{}"))
        me = bytes(int(x) for x in json.loads((await c.recv_type(FT["TUN_CONFIG"]))[1])["ipv4"].split("."))
        # the stats port answers the SYN with SYN-ACK
        c.send(enc(FT["IP"], 0, tcp_syn(me, gw, 40001, r.health)))
        _, rep = await c.recv_type(FT["IP"], timeout=5)
        assert rep[9] == 6 and rep[33] & 0x12 == 0x12
        # anything else on the gateway (here: SSH, and the carrier port itself) gets nothing back
        for port in (22, r.port):
            c.send(enc(FT["IP"], 0, tcp_syn(me, gw, 40002, port)))
        replies = []
        try:
            while True:
                _, rep = await c.recv_type(FT["IP"], timeout=1.5)
                replies.append(struct.unpack("!H", rep[20:22])[0])   # source port of the reply
        except asyncio.TimeoutError:
            pass
        assert not set(replies) & {22, r.port}, replies        # (the stats port may resend its SYN-ACK)
        c.close()
    asyncio.run(go())
    assert r.metrics()["tun_drops_gateway"] == 2
    rules = subprocess.run(sudo() + [shutil.which("iptables") or "iptables", "-w", "-S", "INPUT"],
                           capture_output=True, text=True).stdout.splitlines()
    mine = [x for x in rules if f"-i {DEV}" in x]
    assert mine[-1].endswith("-j DROP") and any(f"--dport {r.health}" in x for x in mine)


def test_the_self_check_sees_the_packet_path(tun_relay):
    """What the keyring-push report tells satmuxctl about packet mode, on a real TUN device.
    It switches ip_forward off for a moment, so it refuses to run where a relay is installed."""
    import satmux
    if os.path.exists("/etc/default/satmux") or os.path.exists("/opt/satmux/satmux.py"):
        pytest.skip("a satmux relay is installed here: this test briefly turns off IP forwarding")
    be = satmux.LinuxTunBackend.__new__(satmux.LinuxTunBackend)   # the relay process's view, rebuilt here
    be.ifname, be.net, be.write_errors, be.last_write_error = DEV, NET, 0, ""
    h = be.health()
    assert h["dev"] == DEV and h["ip_forward"] == "1" and h["nat_masquerade"] is True and h["forward_accept"] is True
    subprocess.run(["sysctl", "-qw", "net.ipv4.ip_forward=0"], check=True)
    try:
        assert be.health()["ip_forward"] == "0"
    finally:
        subprocess.run(["sysctl", "-qw", "net.ipv4.ip_forward=1"], check=True)


def test_initcwnd_is_set_on_the_default_route():
    """--initcwnd raises the initial window on default routes (only where it is safe to touch them)."""
    import satmux
    if os.path.exists("/etc/default/satmux") or not os.environ.get("SATMUX_ROOT_TESTS_ROUTES"):
        pytest.skip("changes the host's default route: set SATMUX_ROOT_TESTS_ROUTES=1 in a throwaway container")
    srv = satmux.Server.__new__(satmux.Server)
    srv.args = type("A", (), {"initcwnd": 48})()
    srv.tune_routes()
    route = subprocess.run(["ip", "-4", "route", "show", "default"], capture_output=True, text=True).stdout
    assert "initcwnd 48" in route and "initrwnd 48" in route, route
    srv.tune_routes()   # idempotent
    assert subprocess.run(["ip", "-4", "route", "show", "default"], capture_output=True, text=True).stdout == route
