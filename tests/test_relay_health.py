"""satmuxctl turns the home relay's self check into plain findings (log and page)."""
import satmuxctl as ctl

GOOD = {"version": "0.5.0", "carriers": 6, "tun_sessions": 1,
        "counters": {"tun_packets_up": 40, "tun_packets_down": 38},
        "tun": {"dev": "satmux0", "dev_state": "unknown", "ip_forward": "1", "nat_masquerade": True,
                "forward_accept": True, "host_fw_forward": True, "write_errors": 0}}


def test_a_healthy_relay_has_no_problems():
    assert ctl.relay_problems(GOOD) == []
    assert ctl.relay_problems(None) == [] and ctl.relay_problems({}) == []
    assert ctl.relay_problems({"counters": {}}) == [], "a relay without packet mode"


def test_each_broken_piece_is_named():
    def broken(**tun):
        return ctl.relay_problems(dict(GOOD, tun=dict(GOOD["tun"], **tun)))
    assert "IP forwarding is off" in broken(ip_forward="0")[0]
    assert "NAT rule" in broken(nat_masquerade=False)[0]
    assert "FORWARD rule" in broken(forward_accept=False)[0]
    assert "inet satmux_host" in broken(host_fw_forward=False)[0]
    assert "is down" in broken(dev_state="down")[0]
    assert "3 packet(s) could not be written" in broken(write_errors=3, last_write_error="OSError 5")[0]
    assert broken(nat_masquerade=None) == [], "unknown (no iptables) is not reported as broken"


def test_traffic_out_and_nothing_back():
    h = dict(GOOD, counters={"tun_packets_up": 120, "tun_packets_down": 0})
    assert ctl.relay_problems(h) == ["120 packet(s) went from devices to the internet and none came back"]


def test_page_state_carries_the_findings(tmp_path):
    auth = ctl.Authority(str(tmp_path / "data"), "home.example", regions=["nl"])
    assert ctl.Console(auth, None).state()["relay_health"] is None
    auth.last_report = {"relay": {}, "exits": [], "health": dict(GOOD, tun=dict(GOOD["tun"], ip_forward="0"))}
    rh = ctl.Console(auth, None).state()["relay_health"]
    assert rh["problems"] and rh["carriers"] == 6 and rh["counters"]["tun_packets_up"] == 40
