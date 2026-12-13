"""Starlink's geofeed (starlink.py) and automatic regions following the Starlink PoP (no network)."""
import os

import satmuxctl as ctl
import starlink

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "starlink-geofeed.csv")
SINGAPORE = [1.29, 103.85]
REGIONS = ["us", "de", "usw", "sg", "jp", "au", "dfw", "gb"]


def fixture_text():
    with open(FIXTURE, encoding="utf-8") as f:
        return f.read()


class Clock:
    t = 1_800_000_000

    def __call__(self):
        return self.t


def feed(**kw):
    f = starlink.StarlinkFeed(fetch=lambda url: fixture_text(), **kw)
    assert f.refresh()
    return f


def test_parse_reads_ranges_and_skips_junk():
    r = starlink.parse(fixture_text())
    assert len(r[4]) == 11 and len(r[6]) == 2, "comment, blank and malformed lines skipped"
    assert r[4] == sorted(r[4])
    assert r[6][0][2:] == ("GB", "GB-LND", "London") or r[6][1][2:] == ("GB", "GB-LND", "London")


def test_lookup_by_address_and_by_network():
    f = feed()
    assert f.lookup("9.161.128.77") == {"city": "Dallas", "region": "US-TX", "country": "US", "loc": [32.78, -96.80]}
    assert f.lookup("9.161.188.0/24")["city"] == "London"
    assert f.lookup("69.195.165.100")["city"] == "Frankfurt"
    assert f.lookup("69.195.165.0/24")["city"] == "Frankfurt", "a /24 holding smaller entries of one city"
    assert f.lookup("69.195.180.0/24")["city"] == "Manchester"
    assert f.lookup("2a0d:3344:5800::/48")["city"] == "London"
    hope_bay = f.lookup("9.161.65.9")
    assert hope_bay["city"] == "Hope Bay" and hope_bay["loc"] is None, "not a PoP city: no coordinates"
    assert f.lookup("2605:59c7:a000:4c6::1") == {"city": None, "region": None, "country": "PK", "loc": None}
    assert f.lookup("8.8.8.8") is None and f.lookup("8.8.8.0/24") is None, "not Starlink"
    assert f.lookup("not an address") is None


def test_refresh_is_daily_cached_and_keeps_the_last_list(tmp_path):
    clock, calls = Clock(), []
    cache = str(tmp_path / "starlink-geofeed.csv")

    def fetch(url):
        calls.append(url)
        if len(calls) > 1:
            raise OSError("offline")
        return fixture_text()
    f = starlink.StarlinkFeed(cache=cache, fetch=fetch, clock=clock)
    assert len(f) == 0 and f.refresh() and len(f) == 13 and calls == [starlink.FEED_URL]
    assert not f.refresh() and len(calls) == 1, "fetched at most once a day"
    clock.t += 86400
    assert not f.refresh() and len(calls) == 2 and len(f) == 13, "a failed fetch keeps what it had"
    again = starlink.StarlinkFeed(cache=cache, fetch=fetch, clock=clock)
    assert len(again) == 13 and again.lookup("65.181.4.1")["city"] == "Tokyo", "a restart reads the cache"
    empty = starlink.StarlinkFeed(fetch=lambda url: "# nothing\n", clock=clock)
    assert not empty.refresh() and len(empty) == 0


class FakeCloud:
    def __init__(self, clock):
        self.clock, self.relays, self.ups = clock, {}, []

    def status(self):
        return [{"region": r, "expires": e} for r, e in sorted(self.relays.items())]

    def up(self, region, hours):
        self.relays[region] = int(self.clock() + hours * 3600)
        self.ups.append(region)


def exit_at(clock, net, ago=30, loc=None, city=None, country=None):
    return {"net": net, "last_seen": clock.t - ago, "city": city, "country": country, "org": "AS14593 SpaceX",
            "loc": loc}


def test_starlink_pop_beats_ip_location():
    clock = Clock()
    cloud = FakeCloud(clock)
    a = ctl.AutoRegions(cloud, REGIONS, clock=clock, starlink=feed())
    # IP location puts the exit at home; Starlink's list says Dallas.
    report = {"relay": {"loc": SINGAPORE}, "exits": [exit_at(clock, "9.161.128.0/24", loc=SINGAPORE,
                                                             city="Singapore", country="SG")]}
    (msg,) = a.consider(report)
    assert cloud.ups == ["dfw"] and msg.startswith("dfw started: traffic exits in Dallas, US (Starlink)")


def test_a_pop_change_on_a_flight_starts_the_next_region():
    clock = Clock()
    cloud = FakeCloud(clock)
    a = ctl.AutoRegions(cloud, REGIONS, clock=clock, starlink=feed())
    london = exit_at(clock, "9.161.188.0/24")
    assert a.consider({"relay": {"loc": SINGAPORE}, "exits": [london]})[0].startswith("gb started")
    clock.t += 1200   # 20 minutes later the plane leaves through Frankfurt; London was seen 10 minutes ago
    report = {"relay": {"loc": SINGAPORE}, "exits": [exit_at(clock, "9.161.188.0/24", ago=600),
                                                     exit_at(clock, "69.195.165.0/24")]}
    out = a.consider(report)
    assert out[0] == "Starlink moved from London, GB to Frankfurt, DE"
    assert out[1].startswith("de started: traffic exits in Frankfurt, DE (Starlink)")
    assert cloud.ups == ["gb", "de"] and a.events[-2]["what"] == "moved"
    clock.t += 1200   # London ages out; nothing new
    assert a.consider({"relay": {"loc": SINGAPORE}, "exits": [exit_at(clock, "69.195.165.0/24")]}) == []


def test_without_the_feed_or_off_starlink_nothing_changes():
    clock = Clock()
    cloud = FakeCloud(clock)
    a = ctl.AutoRegions(cloud, REGIONS, clock=clock, starlink=feed())
    other = {"relay": {"loc": SINGAPORE}, "exits": [exit_at(clock, "8.8.8.0/24", loc=[50.11, 8.68],
                                                            city="Frankfurt", country="DE")]}
    (msg,) = a.consider(other)
    assert msg.startswith("de started: traffic exits in Frankfurt, DE, ") and a.pop is None
    b = ctl.AutoRegions(FakeCloud(clock), REGIONS, clock=clock)
    assert b.consider({"relay": {"loc": SINGAPORE}, "exits": [exit_at(clock, "9.161.128.0/24")]}) == [], \
        "no feed, no location: nothing to go on"
