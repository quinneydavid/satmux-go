"""satmuxctl starts the region nearest a far-away exit point the home relay reports (no network)."""
import pytest

import satmuxctl as ctl

SINGAPORE, FRANKFURT, TOKYO, KL, BANGKOK = [1.29, 103.85], [50.11, 8.68], [35.69, 139.69], [3.14, 101.69], [13.75, 100.5]


class FakeCloud:
    def __init__(self, clock, max_relays=2):
        self.clock, self.max_relays, self.relays, self.ups = clock, max_relays, {}, []

    def status(self):
        return [{"region": r, "expires": e} for r, e in sorted(self.relays.items())]

    def up(self, region, hours):
        if region not in self.relays and len(self.relays) >= self.max_relays:
            raise ctl.CloudError(f"limit {self.max_relays}")
        self.relays[region] = int(self.clock() + hours * 3600)
        self.ups.append(region)


class Clock:
    t = 1_800_000_000

    def __call__(self):
        return self.t


@pytest.fixture
def auto():
    clock = Clock()
    cloud = FakeCloud(clock)
    return ctl.AutoRegions(cloud, ["nl", "us", "sg", "jp"], hours=3, saving_km=2000, clock=clock), cloud, clock


def report(clock, *exits, home=SINGAPORE, ago=60):
    return {"relay": {"city": "Singapore", "country": "SG", "loc": home},
            "exits": [{"city": c, "country": k, "org": "AS1 Sat", "loc": loc, "last_seen": clock.t - ago}
                      for c, k, loc in exits]}


def test_a_far_exit_starts_the_nearest_region_once(auto):
    a, cloud, clock = auto
    r = report(clock, ("Frankfurt", "DE", FRANKFURT))
    (msg,) = a.consider(r)
    assert cloud.ups == ["nl"] and msg.startswith("nl started: traffic exits in Frankfurt, DE")
    clock.t += 300
    assert a.consider(report(clock, ("Frankfurt", "DE", FRANKFURT))) == [], "running long enough: no call"
    assert cloud.ups == ["nl"]


def test_it_extends_while_the_exit_stays_active(auto):
    a, cloud, clock = auto
    a.consider(report(clock, ("Tokyo", "JP", TOKYO)))
    clock.t += 2 * 3600   # 1 h left of 3: under half
    (msg,) = a.consider(report(clock, ("Tokyo", "JP", TOKYO)))
    assert msg.startswith("jp extended") and cloud.relays["jp"] == clock.t + 3 * 3600


def test_near_home_or_stale_exits_start_nothing(auto):
    a, cloud, clock = auto
    for place in (("Singapore", "SG", SINGAPORE), ("Kuala Lumpur", "MY", KL), ("Bangkok", "TH", BANGKOK)):
        assert a.consider(report(clock, place)) == []
    assert a.consider(report(clock, ("Frankfurt", "DE", FRANKFURT), ago=3600)) == [], "not seen for an hour"
    assert a.consider({"relay": {}, "exits": [{"loc": FRANKFURT, "last_seen": clock.t}]}) == [], "home unknown"
    assert a.consider(None) == [] and cloud.ups == []


def test_home_location_can_be_given(auto):
    a, cloud, clock = auto
    a.home_loc = SINGAPORE
    a.consider({"relay": {"loc": None}, "exits": [{"loc": FRANKFURT, "last_seen": clock.t}]})
    assert cloud.ups == ["nl"]


def test_limits_hold_and_refusals_are_not_repeated(auto):
    a, cloud, clock = auto
    cloud.max_relays = 1
    cloud.relays["sg"] = clock.t + 40 * 3600   # one started by hand
    (msg,) = a.consider(report(clock, ("Frankfurt", "DE", FRANKFURT)))
    assert "not started (limit 1)" in msg and cloud.ups == []
    clock.t += 300
    assert a.consider(report(clock, ("Frankfurt", "DE", FRANKFURT))) == [], "same refusal: quiet for 30 min"
    assert [e["what"] for e in a.events] == ["not started"]


def test_two_far_exits_two_regions(auto):
    a, cloud, clock = auto
    a.consider(report(clock, ("Frankfurt", "DE", FRANKFURT), ("Tokyo", "JP", TOKYO)))
    assert sorted(cloud.ups) == ["jp", "nl"]


def test_page_state_shows_automatic_starts(tmp_path, auto):
    a, cloud, clock = auto
    auth = ctl.Authority(str(tmp_path / "data"), "home.example", regions=["nl", "sg"])
    auth.last_report = report(clock, ("Frankfurt", "DE", FRANKFURT))
    a.consider(auth.last_report)
    s = ctl.Console(auth, None, auto=a).state()
    assert s["auto"]["on"] and s["auto"]["events"][0]["region"] == "nl"
    assert s["exits"] == [{"city": "Frankfurt", "country": "DE", "org": "AS1 Sat", "last_seen": clock.t - 60}]
    assert ctl.Console(auth, None).state()["auto"] == {"on": False}
