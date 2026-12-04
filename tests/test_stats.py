"""The stats page: StatsRecorder accounting, /stats.json from a real relay, persistence, stats.satmux."""
import asyncio
import json
import os
import urllib.request
import zlib

import satmux
from wire import FT, Carrier, enc, open_payload


def test_recorder_windows_percentiles_and_keys():
    r = satmux.StatsRecorder()
    now = 1_800_000_000
    r.buckets = []
    for minute, (payload, wire) in enumerate([(1000, 300), (5000, 900), (0, 0)]):
        t = now - (2 - minute) * 60
        b = {"t": t // 60 * 60, "keys": {"alice": {"payload_down": payload, "dwire_down": wire}}, "rtt": [600, 650, 900],
             "connect": [3.0], "payload_down": payload, "dwire_down": wire, "opens": 2}
        r.buckets.append(b)
    snap = r.snapshot(60, now=now)
    w = snap["window"]
    assert w["payload_down"] == 6000 and w["dwire_down"] == 1200 and w["opens"] == 6
    assert w["rtt_p50"] == 650 and w["rtt_p90"] == 900 and w["connect_p50"] == 3.0
    assert snap["series"]["payload"][-3:] == [1000, 5000, 0] and len(snap["series"]["t"]) == 60
    assert snap["keys"]["alice"]["payload_down"] == 6000
    assert satmux.StatsRecorder.pct([], 0.5) is None


def test_recorder_trims_and_round_trips_to_disk(tmp_path):
    path = str(tmp_path / "stats.json")
    r = satmux.StatsRecorder(path)
    r.add("opens", 3, "bob")
    r.add("rtt_saved", 5, "bob")
    for i in range(100):
        r.sample("rtt", 600 + i)
    assert len(r.buckets[-1]["rtt"]) == satmux.StatsRecorder.SAMPLE_CAP
    r.save()
    again = satmux.StatsRecorder(path)
    assert again.totals["opens"] == 3 and again.snapshot(5)["keys"]["bob"]["rtt_saved"] == 5
    (tmp_path / "bad.json").write_text("{not json")
    assert satmux.StatsRecorder(str(tmp_path / "bad.json")).totals["opens"] == 0


def get(relay, path):
    return urllib.request.urlopen(f"http://127.0.0.1:{relay.health}{path}", timeout=5)


def stats(relay, minutes=60):
    return json.loads(get(relay, f"/stats.json?minutes={minutes}").read())


def test_stats_json_and_page_from_a_real_relay(relay_factory, http_server, tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    r = relay_factory("--allow-cidr", "127.0.0.0/8", "--state-dir", str(state), "--rtt-probe-interval", "1",
                      "--idle-timeout", "6")

    async def go():
        c = await Carrier.connect("127.0.0.1", r.port, r.psk)
        # a ground fetch of a very compressible page
        c.send(enc(FT["FETCH"], 1, zlib.compress(f"GET\nhttp://127.0.0.1:{http_server}/big".encode())))
        # a 0-RTT stream to the relay's own stats page through the magic host name
        c.send(enc(FT["OPEN"], 3, open_payload("stats.satmux", 80)),
               enc(FT["DATA"], 3, b"GET /healthz HTTP/1.1\r\nHost: stats.satmux\r\n\r\n"))
        ended, stream3, probes = set(), b"", 0
        while ended != {1, 3} or probes < 1:
            t, sid, p = await c.recv()
            if t == FT["PING"]:            # relay-initiated RTT probe: answer like any client does
                c.send(enc(FT["PONG"], 0, p))
                probes += 1
            elif sid == 3 and t == FT["DATA"]:
                stream3 += p
            elif t in (FT["FIN"], FT["RST"]):
                ended.add(sid)
        assert b"ok " in stream3
        await asyncio.sleep(0.3)
        d = stats(r)
        w = d["window"]
        assert w["fetches"] == 1 and w["opens"] == 1
        assert w["rtt_saved"] == 3 + 2          # fetch: DNS+TCP+TLS; stream by name: connect + DNS
        assert w["payload_down"] > 90000 and w["dwire_down"] < w["payload_down"] / 10
        assert w["rtt_p50"] is not None and w["rtt_p50"] < 1000
        assert w["connect_p50"] is not None
        assert d["keys"]["alice"]["fetches"] == 1
        assert [cr["key"] for cr in d["carriers"]] == ["alice"] and d["carriers"][0]["rtt_ms"] is not None
        assert d["sessions"] == 1 and d["server"].startswith("satmux/")
        c.close()
    asyncio.run(go())

    page = get(r, "/")
    body = page.read().decode()
    assert page.headers["Content-Type"].startswith("text/html")
    assert "default-src 'self'" in page.headers["Content-Security-Policy"]
    assert "<title>satmux relay</title>" in body and "stats.json" in body
    assert "cdn" not in body.lower()
    # history survives a restart
    r.stop()
    assert os.path.exists(state / "stats.json")
    r2 = relay_factory("--state-dir", str(state))
    assert stats(r2, 1440)["totals"]["fetches"] == 1




class FakeGeo:
    """Stands in for ipinfo.io: the relay is in Singapore, the client exit (127.0.0.1) in Amsterdam."""
    RELAY = {"ip": "203.0.113.10", "city": "Singapore", "region": "Singapore", "country": "SG", "loc": "1.2897,103.8501",
             "org": "AS64500 Example VPS"}
    EXIT = {"ip": "127.0.0.1", "city": "Amsterdam", "region": "North Holland", "country": "NL", "loc": "52.3740,4.8897",
            "org": "AS206433 SITA"}

    def __init__(self):
        import http.server
        import threading
        paths = self.paths = []

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                paths.append(self.path)
                body = json.dumps(FakeGeo.RELAY if self.path == "/json" else FakeGeo.EXIT).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}/{{ip}}/json"


def wait_places(relay, ok, timeout=10.0):
    import time
    deadline = time.time() + timeout
    while time.time() < deadline:
        p = stats(relay)["places"]
        if ok(p):
            return p
        time.sleep(0.2)
    raise AssertionError(f"places never became ready: {p}")


def connect_once(relay):
    async def go():
        c = await Carrier.connect("127.0.0.1", relay.port, relay.psk)
        await asyncio.sleep(0.2)
        c.close()
    asyncio.run(go())


def test_places_measured_exit_to_relay(relay_factory):
    geo = FakeGeo()
    r = relay_factory("--geoip-url", geo.url, "--geoip-private")
    connect_once(r)
    p = wait_places(r, lambda p: p["relay"] and p["exits"] and p["exits"][0]["geo"] and p["exits"][0]["method"] == "tcp")
    assert p["relay"]["city"] == "Singapore" and p["lookups"] is True
    ex = p["exits"][0]
    assert ex["ip"] == "127.0.0.1" and ex["geo"]["city"] == "Amsterdam" and ex["geo"]["org"] == "AS206433 SITA"
    assert 10000 < ex["distance_km"] < 11000
    assert ex["ground_ms"] < 25 and ex["verdict"] == "good"     # measured: loopback is close
    assert ex["carriers"] == 1
    assert sorted(set(geo.paths)) == ["/127.0.0.1/json", "/json"]   # only the exit and the relay itself


def test_places_distance_estimate_says_far(relay_factory):
    geo = FakeGeo()
    r = relay_factory("--geoip-url", geo.url, "--geoip-private", "--no-ground-probe")
    connect_once(r)
    p = wait_places(r, lambda p: p["relay"] and p["exits"] and p["exits"][0]["geo"])
    ex = p["exits"][0]
    assert ex["method"] == "distance estimate" and 120 < ex["ground_ms"] < 180 and ex["verdict"] == "far"


def test_places_lookups_off(relay_factory):
    r = relay_factory("--geoip-url", "", "--no-ground-probe")
    connect_once(r)
    p = stats(r)["places"]
    assert p["lookups"] is False and p["relay"] is None
    assert p["exits"][0]["geo"] is None and p["exits"][0]["verdict"] is None


def key_paths(o, prefix=""):
    """Every key path of a JSON value; list items are merged, dicts of names (keys/totals) included."""
    out = set()
    if isinstance(o, dict):
        for k, v in o.items():
            p = f"{prefix}.*" if prefix == ".keys" else f"{prefix}.{k}"   # keys: one entry per key name
            out.add(p)
            out |= key_paths(v, p)
    elif isinstance(o, list):
        for item in o:
            out |= key_paths(item, prefix + "[]")
    return out


def test_app_stats_fixture_matches_a_real_relay(relay_factory):
    """tests/vectors/stats.json is what the Swift RelayStats tests decode. Every field in it must still be
    produced by the relay, so the apps never test against a shape the relay no longer sends."""
    geo = FakeGeo()
    r = relay_factory("--geoip-url", geo.url, "--geoip-private", "--no-ground-probe", "--rtt-probe-interval", "1")

    async def go():
        c = await Carrier.connect("127.0.0.1", r.port, r.psk)
        ping = await c.recv_type(FT["PING"], timeout=20)   # relay RTT probe (slow on a busy CI runner)
        c.send(enc(FT["PONG"], 0, ping[1]))                 # answering it gives rtt_p50
        await asyncio.sleep(0.3)
        p = wait_places(r, lambda p: p["relay"] and p["exits"] and p["exits"][0]["verdict"])
        assert p["exits"][0]["method"] == "distance estimate"
        real = stats(r)
        c.close()
        return real
    real = asyncio.run(go())
    with open(os.path.join(os.path.dirname(__file__), "vectors", "stats.json")) as f:
        fixture = json.load(f)
    missing = key_paths(fixture) - key_paths(real)
    assert not missing, f"fields in tests/vectors/stats.json the relay no longer sends: {sorted(missing)}"
