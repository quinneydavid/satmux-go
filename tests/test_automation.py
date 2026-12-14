"""The automation API: server pairing for hands-off tests, by bearer token only, never the login header."""
import json
import logging
import urllib.error
import urllib.request

import pytest

import satmuxctl as ctl

TOKEN = "t0k3n-" + "a" * 40


@pytest.fixture
def auth(tmp_path):
    return ctl.Authority(str(tmp_path / "data"), "home.example", regions=["nl"])


def serve(auth, token):
    return ctl.serve_health(0, "home.example", ctl.State(), 300, ctl.Console(auth, None, automation_token=token))


@pytest.fixture
def api(auth):
    srv = serve(auth, TOKEN)
    yield f"http://127.0.0.1:{srv.server_port}", auth
    srv.shutdown()


def call(url, path, body=None, token=TOKEN, headers=None, method=None):
    h = dict(headers or {})
    if token is not None:
        h["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode() if body is not None else None
    if data is not None:
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(url + path, data=data, headers=h, method=method or ("POST" if data is not None else "GET"))
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw or b"{}")
        except ValueError:
            return e.code, {"raw": raw.decode()}


def request_for(auth, code, name):
    """A pairing request as the home relay passes it on."""
    auth.take_pairing([{"code": code, "name": name, "addr": "127.0.0.1", "port": 1, "pin": "ab" * 32, "t": 1}])
    return auth.pending_pairings()[0]["id"]


def test_off_when_unset(auth):
    srv = serve(auth, "")
    url = f"http://127.0.0.1:{srv.server_port}"
    try:
        assert call(url, "/api/automation/state")[0] == 404
        assert call(url, "/api/automation/servers/pair", {"label": "Cabin"})[0] == 404
        assert call(url, "/api/automation/state", headers={"Remote-User": "admin"})[0] == 404
    finally:
        srv.shutdown()
    assert auth.open_pairings() == {}


def test_short_token_keeps_it_off(monkeypatch, caplog):
    monkeypatch.setenv("SATMUX_AUTOMATION_TOKEN", "xq7zz-short")
    with caplog.at_level(logging.WARNING, logger="satmuxctl"):
        assert ctl.automation_token_from_env() == ""
    assert "xq7zz" not in caplog.text and "automation stays off" in caplog.text
    monkeypatch.setenv("SATMUX_AUTOMATION_TOKEN", TOKEN)
    assert ctl.automation_token_from_env() == TOKEN
    assert ctl.settings_view()["SATMUX_AUTOMATION_TOKEN"] == {"set": True}
    monkeypatch.delenv("SATMUX_AUTOMATION_TOKEN")
    assert ctl.settings_view()["SATMUX_AUTOMATION_TOKEN"] == {"set": False}


def test_wrong_or_missing_token(api):
    url, auth = api
    assert call(url, "/api/automation/state", token=None)[0] == 401
    assert call(url, "/api/automation/state", token="nope")[0] == 401
    assert call(url, "/api/automation/state", token=None, headers={"Authorization": "Basic " + TOKEN})[0] == 401
    assert call(url, "/api/automation/state", token=TOKEN + "x")[0] == 401
    assert call(url, "/api/automation/servers/pair", {"label": "Cabin"}, token="nope")[0] == 401
    assert auth.open_pairings() == {}


def test_login_header_is_refused(api):
    url, auth = api
    code, doc = call(url, "/api/automation/state", headers={"Remote-User": "admin"})
    assert code == 403
    assert call(url, "/api/automation/servers/pair", {"label": "Cabin"}, headers={"Remote-User": ""})[0] == 403
    assert auth.open_pairings() == {}
    # and the token does not open the page
    assert call(url, "/api/state")[0] == 403
    assert call(url, "/api/servers/pair", {"label": "Cabin"}, headers={"X-Satmux": "1"})[0] == 403


def test_pair_approve_check_remove(api):
    url, auth = api
    code, p = call(url, "/api/automation/servers/pair", {"label": "Cabin"})
    assert code == 200 and set(p) >= {"code", "command", "expires"} and p["name"] == "cabin.home.example"
    assert f"--pair {p['code']}@home.example" in p["command"]
    rid = request_for(auth, p["code"], p["name"])
    code, st = call(url, "/api/automation/state")
    assert code == 200 and set(st) == {"servers", "pairing"}
    assert st["pairing"] == [{"id": rid, "code": p["code"], "label": "Cabin", "name": "cabin.home.example",
                              "addr": "127.0.0.1:1"}]
    assert [s["name"] for s in st["servers"]] == ["home.example"]
    code, doc = call(url, f"/api/automation/pairing/{rid}/approve", {})
    assert code == 200 and doc["name"] == "cabin.home.example" and "push" in doc
    st = call(url, "/api/automation/state")[1]
    assert st["pairing"] == [] and [s["name"] for s in st["servers"]] == ["home.example", "cabin.home.example"]
    assert call(url, f"/api/automation/pairing/{rid}/approve", {})[0] == 400       # used up
    assert call(url, "/api/automation/servers/cabin.home.example/remove", {}) == (200, {"removed": "cabin.home.example"})
    assert call(url, "/api/automation/servers/cabin.home.example/remove", {})[0] == 404
    code, doc = call(url, "/api/automation/servers/home.example/remove", {})
    assert code == 400 and "can't be removed" in doc["error"]
    assert [s["name"] for s in auth.servers()] == ["home.example"]


def test_decline(api):
    url, auth = api
    p = call(url, "/api/automation/servers/pair", {"label": "Lake"})[1]
    rid = request_for(auth, p["code"], p["name"])
    assert call(url, f"/api/automation/pairing/{rid}/decline", {}) == (200, {"declined": rid})
    assert call(url, f"/api/automation/pairing/{rid}/decline", {})[0] == 404
    assert auth.open_pairings() == {} and auth.extra_servers() == []


@pytest.mark.parametrize("method,path", [
    ("GET", "/api/automation/devices"), ("POST", "/api/automation/devices"),
    ("GET", "/api/automation/settings"), ("POST", "/api/automation/settings"),
    ("POST", "/api/automation/vpns"), ("POST", "/api/automation/regions/nl/up"),
    ("POST", "/api/automation/servers"), ("POST", "/api/automation/servers/home.example/rename"),
    ("GET", "/api/automation/servers/pair"), ("GET", "/api/automation/pairing/x/approve"),
    ("POST", "/api/automation/state"), ("GET", "/api/automation"), ("GET", "/api/automation/api/state"),
])
def test_nothing_else(api, method, path):
    url, auth = api
    assert call(url, path, {"name": "phone", "label": "x"} if method == "POST" else None, method=method)[0] == 404
    assert auth.devices() == {} and auth.extra_servers() == []


def test_body_size_limit(api):
    url, auth = api
    assert call(url, "/api/automation/servers/pair", {"label": "x" * 20000})[0] == 413
    assert auth.open_pairings() == {}


def test_failed_tries_are_limited(api, monkeypatch):
    url, auth = api
    for _ in range(ctl.AUTOMATION_MAX_FAILS - 1):
        assert call(url, "/api/automation/state", token="nope")[0] == 401
    assert call(url, "/api/automation/state")[0] == 200       # still below the limit
    assert call(url, "/api/automation/state", token="nope")[0] == 401
    assert call(url, "/api/automation/state")[0] == 429        # blocked, even with the right token
    assert call(url, "/api/automation/servers/pair", {"label": "Cabin"})[0] == 429
    assert auth.open_pairings() == {}


def test_lockout_ends():
    now = [1000.0]
    gate = ctl.AutomationGate(TOKEN, clock=lambda: now[0])
    for _ in range(ctl.AUTOMATION_MAX_FAILS):
        gate.failed("192.0.2.1")
    assert gate.is_blocked("192.0.2.1") and not gate.is_blocked("192.0.2.2")
    now[0] += ctl.AUTOMATION_LOCKOUT_S - 1
    assert gate.is_blocked("192.0.2.1")
    now[0] += 2
    assert not gate.is_blocked("192.0.2.1")
    for _ in range(ctl.AUTOMATION_MAX_FAILS - 1):   # spread over more than a minute: no lockout
        gate.failed("192.0.2.3")
        now[0] += 10
    gate.failed("192.0.2.3")
    assert not gate.is_blocked("192.0.2.3")
    assert gate.check(f"Bearer {TOKEN}") and gate.check(f"bearer  {TOKEN} ") and not gate.check(TOKEN)


def test_calls_are_logged_without_the_token(api, caplog):
    url, auth = api
    with caplog.at_level(logging.INFO, logger="satmuxctl"):
        call(url, "/api/automation/state")
        call(url, "/api/automation/state", token=TOKEN[:-1] + "b")
        call(url, "/api/automation/servers/pair", {"label": "Cabin"})
        call(url, "/api/automation/state", headers={"Remote-User": "admin"})
    text = caplog.text
    assert "automation GET /api/automation/state -> 200 from 127.0.0.1" in text
    assert "automation GET /api/automation/state -> 401 from 127.0.0.1" in text
    assert "automation POST /api/automation/servers/pair -> 200 from 127.0.0.1" in text
    assert "-> 403 from 127.0.0.1" in text
    assert TOKEN not in text and TOKEN[:-1] not in text
