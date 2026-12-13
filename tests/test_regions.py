"""Regions on request: Vultr's list, the chosen regions, device wishes, and stopping unused regions
(no network: the cloud and the region relays are fakes)."""
import pytest

import satmuxctl as ctl


class Clock:
    t = 1_800_000_000.0

    def __call__(self):
        return self.t


class FakeCloud:
    max_hours = 48

    def __init__(self):
        self.relays, self.ups, self.downs = {}, [], []

    def status(self):
        return [{"region": r, "ip": ip, "expires": 0} for r, ip in sorted(self.relays.items())]

    def up(self, region, hours):
        self.ups.append((region, hours))
        self.relays[region] = f"203.0.113.{len(self.relays) + 1}"

    def down(self, region):
        self.downs.append(region)
        return self.relays.pop(region, None) is not None


@pytest.fixture
def setup(tmp_path):
    ctl.apply_catalog(ctl.BUILTIN_REGIONS)
    clock = Clock()
    auth = ctl.Authority(str(tmp_path / "data"), "satmux.example", [], clock=clock)
    auth.add_device("phone")
    auth.add_device("partner")
    cloud = FakeCloud()
    control = ctl.RegionControl(auth, cloud, idle_s=900, clock=clock, runner=lambda fn: fn())
    pushes = {}   # region name -> carriers its relay reports (missing: not reachable yet)

    def push_to(host, port, relay_name, pin, regions=None):
        if relay_name not in pushes:
            raise ctl.CloudError("connection refused")
        return {"health": {"carriers": pushes[relay_name]}}, pin
    auth.push_to = push_to
    return auth, cloud, control, clock, pushes


def test_vultr_list_is_used_and_keeps_the_old_names():
    rows = list(ctl.BUILTIN_REGIONS) + [("xyz", "Newtown", "NZ", "Australia")]
    ctl.apply_catalog(rows)
    try:
        assert ctl.REGIONS["nl"] == "ams" and ctl.REGIONS["jp"] == "nrt", "first regions keep their DNS names"
        assert ctl.REGIONS["dfw"] == "dfw" and ctl.REGION_INFO["dfw"]["city"] == "Dallas"
        assert ctl.REGION_INFO["us"]["city"] == "New York"
        assert "xyz" in ctl.REGIONS and ctl.REGION_INFO["xyz"]["loc"] is None, "a new place: offered, no estimate"
    finally:
        ctl.apply_catalog(ctl.BUILTIN_REGIONS)


def test_catalog_refresh_fetches_daily_caches_and_survives_errors(tmp_path):
    clock, calls = Clock(), []

    def fetch(url):
        calls.append(url)
        return {"regions": [{"id": "ams", "city": "Amsterdam", "country": "NL", "continent": "Europe"},
                            {"id": "abc", "city": "Somewhere", "country": "XX", "continent": "Asia"}]}
    cache = str(tmp_path / "vultr.json")
    cat = ctl.RegionCatalog(cache=cache, fetch=fetch, clock=clock)
    try:
        assert cat.refresh() and set(ctl.REGIONS) == {"nl", "abc"}
        assert not cat.refresh() and len(calls) == 1, "once a day"
        clock.t += 86401
        cat.fetch = lambda url: (_ for _ in ()).throw(OSError("offline"))
        assert not cat.refresh() and set(ctl.REGIONS) == {"nl", "abc"}, "an error keeps the last list"
        ctl.apply_catalog(ctl.BUILTIN_REGIONS)
        ctl.RegionCatalog(cache=cache, fetch=fetch, clock=clock)
        assert set(ctl.REGIONS) == {"nl", "abc"}, "the cached list loads at start"
    finally:
        ctl.apply_catalog(ctl.BUILTIN_REGIONS)


def test_every_device_gets_the_recommended_regions_and_cannot_choose(setup):
    auth, *_ = setup
    assert auth.device_regions("phone") == ctl.DEFAULT_REGIONS == auth.recommended == auth.regions
    devs = auth.devices()
    devs["partner"]["regions"] = ["icn"]   # stored by an older version
    auth._save("devices.json", devs)
    assert auth.device_regions("partner") == ctl.DEFAULT_REGIONS and auth.regions == ctl.DEFAULT_REGIONS


def test_the_document_devices_see(setup):
    auth, cloud, control, clock, pushes = setup
    doc = control.doc()
    assert [r["key"] for r in doc["regions"]] == ctl.DEFAULT_REGIONS
    tokyo = next(r for r in doc["regions"] if r["key"] == "jp")
    assert tokyo["host"] == "jp.satmux.example" and tokyo["state"] == "off" and len(tokyo["pin"]) == 64
    assert tokyo["city"] == "Tokyo" and tokyo["loc"]
    assert doc["catalog"] == [] and doc["starters"] == [] and doc["max"] == 0, "nothing to choose or start"
    assert doc["idle_minutes"] == 15 and doc["devices"]["phone"] == ctl.DEFAULT_REGIONS


def test_a_region_started_on_the_page_turns_on_when_its_relay_answers(setup):
    auth, cloud, control, clock, pushes = setup
    control.start("jp", "page")
    assert cloud.ups == [("jp", 48)]
    control.tick()
    assert next(r for r in control.doc()["regions"] if r["key"] == "jp")["state"] == "starting", "running, relay not answering yet"
    pushes["jp.satmux.example"] = 1
    control.tick()
    tokyo = next(r for r in control.doc()["regions"] if r["key"] == "jp")
    assert tokyo["state"] == "on" and tokyo["ip"] == "203.0.113.1", "the app dials the address, not the new name"
    assert next(r for r in control.doc()["regions"] if r["key"] == "de")["ip"] is None
    control.start("jp", "page")
    assert len(cloud.ups) == 1, "already running: not started twice"


def test_devices_cannot_start_or_choose_regions(setup):
    auth, cloud, control, clock, pushes = setup
    control.wants([{"device": "phone", "action": "start", "region": "jp"},
                   {"device": "stranger", "action": "start", "region": "jp"},
                   {"device": "phone", "action": "choose", "regions": ["icn"]}])
    assert cloud.ups == [] and auth.device_regions("phone") == ctl.DEFAULT_REGIONS


def test_a_region_stops_15_minutes_after_its_last_device_left(setup):
    auth, cloud, control, clock, pushes = setup
    control.start("jp", "phone")
    pushes["jp.satmux.example"] = 2
    control.tick()
    clock.t += 3600   # in use for an hour
    control.tick()
    assert "jp" in cloud.relays
    pushes["jp.satmux.example"] = 0   # everyone disconnected
    clock.t += 600
    control.tick()
    assert "jp" in cloud.relays, "10 minutes: still there (a reconnect would find it)"
    clock.t += 301
    control.tick()
    assert cloud.downs == ["jp"] and "jp" not in cloud.relays
    assert next(r for r in control.doc()["regions"] if r["key"] == "jp")["state"] == "off"
    assert "unused" in control.events[-1]["what"]


def test_a_region_nobody_ever_used_stops_too(setup):
    auth, cloud, control, clock, pushes = setup
    cloud.relays["nl"] = "203.0.113.9"   # started on the page, or before a restart
    pushes["nl.satmux.example"] = 0
    control.tick()
    clock.t += 901
    control.tick()
    assert cloud.downs == ["nl"]


def test_an_unused_automatic_region_is_not_started_again_right_away(setup):
    auth, cloud, control, clock, pushes = setup
    auto = ctl.AutoRegions(cloud, auth.regions, hours=3, clock=clock)
    control.auto = auto
    cloud.relays["de"] = "203.0.113.5"
    pushes["de.satmux.example"] = 0
    control.tick()
    clock.t += 901
    control.tick()
    assert auto.suppress["de"] > clock.t
    report = {"relay": {"loc": [1.29, 103.85]},
              "exits": [{"city": "Frankfurt", "country": "DE", "loc": [50.11, 8.68], "last_seen": clock.t - 60}]}
    cloud.ups.clear()
    auto.consider(report)
    assert cloud.ups == [], "the app stayed on home last time; no flapping"


def test_each_device_exits_automatic_or_home(setup):
    auth, cloud, control, clock, pushes = setup
    assert auth.default_location("partner") == "auto"
    assert auth.set_default_location("partner", "home") == "home"
    assert control.doc()["defaults"] == {"partner": "home", "phone": "auto"}
    with pytest.raises(ctl.CloudError):
        auth.set_default_location("partner", "nl")
    devs = auth.devices()
    devs["phone"]["default"] = "jp"   # set by an older version
    auth._save("devices.json", devs)
    assert auth.default_location("phone") == "auto"


def test_settings_from_the_page_keep_secrets_and_validate(tmp_path, monkeypatch):
    monkeypatch.setenv("SATMUX_DATA", str(tmp_path))
    for key in ctl.SETTINGS:
        monkeypatch.delenv(key, raising=False)
    assert ctl.save_settings({"CF_API_TOKEN": "secret-token-abcd1234", "SATMUX_DNS_ZONE": "example.com",
                              "SATMUX_IDLE_MINUTES": "20", "SATMUX_AUTO_REGIONS": "true"}) == \
        ["CF_API_TOKEN", "SATMUX_DNS_ZONE", "SATMUX_IDLE_MINUTES", "SATMUX_AUTO_REGIONS"]
    view = ctl.settings_view()
    assert view["CF_API_TOKEN"] == {"set": True, "hint": "…1234"}, "a secret never goes back to the page"
    assert view["SATMUX_AUTO_REGIONS"] == {"value": "on"} and view["SATMUX_IDLE_MINUTES"] == {"value": "20"}
    assert ctl.save_settings({"CF_API_TOKEN": ""}) == [], "an empty secret field keeps the secret"
    for bad in ({"SATMUX_IDLE_MINUTES": "2"}, {"SATMUX_HOME_RELAY": "not an address"}, {"NOPE": "x"},
                {"SATMUX_DNS_ZONE": "bad zone!"}):
        with pytest.raises(ctl.CloudError):
            ctl.save_settings(bad)
    monkeypatch.delenv("CF_API_TOKEN")
    assert ctl.load_settings()["CF_API_TOKEN"] == "secret-token-abcd1234"
    assert oct((tmp_path / "settings.json").stat().st_mode & 0o777) == "0o600"


def test_setup_mode_offers_only_settings(tmp_path, monkeypatch):
    monkeypatch.setenv("SATMUX_DATA", str(tmp_path))
    console = ctl.SetupConsole("Remote-User", ["CF_API_TOKEN"])
    assert console.handle("GET", "/api/state", {}) == (200, {"setup": True, "missing": ["CF_API_TOKEN"]})
    assert console.handle("POST", "/api/devices", {"name": "x"})[0] == 404


def test_a_profile_lists_the_recommended_regions(setup):
    auth, *_ = setup
    auth._save("home.json", {"pin": "ab" * 32})
    uri = auth.profile("phone")
    assert uri.count("relay=") == len(ctl.DEFAULT_REGIONS) and "jp.satmux.example" in uri


def test_a_device_can_turn_a_region_off_now(setup):
    auth, cloud, control, clock, pushes = setup
    control.start("jp", "phone")
    pushes["jp.satmux.example"] = 1
    control.tick()
    control.wants([{"device": "stranger", "action": "stop", "region": "jp"}])
    assert "jp" in cloud.relays, "only known devices turn a region off"
    control.wants([{"device": "phone", "action": "stop", "region": "jp"}])
    assert cloud.downs == ["jp"] and next(r for r in control.doc()["regions"] if r["key"] == "jp")["state"] == "off"
    assert control.events[-1]["what"] == "turned off by phone"



def _tick_for(control, clock, seconds, step=15):
    for _ in range(int(seconds // step)):
        clock.t += step
        control.tick()


def test_a_relay_vm_that_stops_answering_is_replaced(setup):
    auth, cloud, control, clock, pushes = setup
    control.start("jp", "page")
    pushes["jp.satmux.example"] = 2
    control.tick()
    del pushes["jp.satmux.example"]          # the VM died
    _tick_for(control, clock, 150)
    assert cloud.downs == [], "under 3 minutes: a blip, not replaced"
    _tick_for(control, clock, 45)
    assert cloud.downs == ["jp"] and cloud.ups == [("jp", 48), ("jp", 48)], "replaced in the same region"
    assert control.events[-1]["what"] == "not responding; replaced"
    assert control.state("jp", control.running(fresh=True)) == "starting"
    pushes["jp.satmux.example"] = 2
    control.tick()
    assert control.state("jp", control.running(fresh=True)) == "on"


def test_a_new_vm_that_never_answers_is_replaced_after_ten_minutes(setup):
    auth, cloud, control, clock, pushes = setup
    control.start("jp", "page")
    control.tick()
    _tick_for(control, clock, 580)
    assert cloud.downs == [], "booting"
    _tick_for(control, clock, 30)
    assert cloud.downs == ["jp"]


def test_replacing_stops_after_three_in_an_hour(setup):
    auth, cloud, control, clock, pushes = setup
    control.start("jp", "page")
    control.tick()
    pushes["jp.satmux.example"] = 1          # in use, so the idle stop stays away
    for _ in range(5):
        _tick_for(control, clock, 600)
        auth_seen = control.last_used.get("jp")
        assert auth_seen is not None
    assert cloud.downs == []
    del pushes["jp.satmux.example"]
    for _ in range(5):
        control.last_used["jp"] = clock.t     # still wanted
        _tick_for(control, clock, 615)
    assert cloud.downs == ["jp"] * 3, "three replacements, then the brake"
    assert control.state("jp", control.running(fresh=True)) == "failing"
    assert "left off" in control.events[-1]["what"]
    control.stop("jp", "page")
    assert control.state("jp", control.running(fresh=True)) == "off"


def test_a_failed_replacement_is_reported(setup):
    auth, cloud, control, clock, pushes = setup
    control.start("jp", "page")
    pushes["jp.satmux.example"] = 1
    control.tick()
    del pushes["jp.satmux.example"]

    def no_room(region, hours):
        raise ctl.CloudError("Vultr is out of capacity")
    cloud.up = no_room
    _tick_for(control, clock, 195)
    assert cloud.downs == ["jp"] and "not replaced (Vultr is out of capacity)" in control.events[-1]["what"]
    assert control.state("jp", control.running(fresh=True)) == "off"
