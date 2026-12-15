"""API keys: made and revoked on the page only, used on /api/v1/ by bearer key only, each key limited
to its scopes, and no key ever sees a secret."""
import hashlib
import json
import logging
import os
import stat
import urllib.error
import urllib.request

import pytest

import satmuxctl as ctl
from test_vpns import PRIV, PSK, WG_CONF


@pytest.fixture
def auth(tmp_path):
    a = ctl.Authority(str(tmp_path / "data"), "home.example", regions=["nl"])
    a._save("home.json", {"pin": "ab" * 32})   # device links need the home relay's pin
    return a


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


@pytest.fixture
def api(auth, monkeypatch, tmp_path):
    monkeypatch.setenv("SATMUX_DATA", auth.dir)
    for k in ctl.SETTINGS:   # settings saved in a test are undone after it
        monkeypatch.setenv(k, os.environ.get(k, ""))
    restarts = []   # a settings change restarts satmuxctl: not here
    monkeypatch.setattr(ctl.threading, "Timer", lambda *a, **k: type("T", (), {"start": lambda s: restarts.append(1)})())
    console = ctl.Console(auth, None)
    console.keys.clock = Clock()
    srv = ctl.serve_health(0, "home.example", ctl.State(), 300, console)
    yield Api(f"http://127.0.0.1:{srv.server_port}", auth, console)
    srv.shutdown()


class Api:
    def __init__(self, url, auth, console):
        self.url, self.auth, self.console, self.seen = url, auth, console, []

    def raw(self, method, path, body=None, headers=None):
        h = dict(headers or {})
        data = json.dumps(body).encode() if body is not None else None
        if data is not None:
            h["Content-Type"] = "application/json"
        req = urllib.request.Request(self.url + path, data=data, headers=h, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                code, text = r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            code, text = e.code, e.read().decode()
        self.seen.append((method, path, text))
        try:
            return code, json.loads(text or "{}")
        except ValueError:
            return code, {"raw": text}

    def page(self, method, path, body=None):
        """The page, through the login proxy."""
        return self.raw(method, path, body, {"Remote-User": "admin", "X-Satmux": "1"})

    def key(self, method, path, key, body=None, headers=None):
        return self.raw(method, path, body, {"Authorization": f"Bearer {key}", **(headers or {})})

    def new_key(self, scopes=(), expires="90d", name="Assistant"):
        code, doc = self.page("POST", "/api/keys", {"name": name, "scopes": list(scopes), "expires": expires})
        assert code == 200, doc
        return doc["key"]


def request_for(auth, code, name):
    auth.take_pairing([{"code": code, "name": name, "addr": "127.0.0.1", "port": 1, "pin": "cd" * 32, "t": 1}])
    return auth.pending_pairings()[0]["id"]


def test_create_list_revoke_on_the_page(api):
    code, doc = api.page("POST", "/api/keys", {"name": "Assistant", "scopes": ["vpns", "devices"], "expires": "90d"})
    assert code == 200
    key = doc["key"]
    assert key.startswith("smx_") and ctl.API_KEY_RE.match(key) and len(key) == 56
    assert doc["last4"] == key[-4:] and doc["scopes"] == ["devices", "vpns"]
    assert doc["expires"] == doc["created"] + 90 * 86400 and doc["last_used"] is None
    code, listed = api.page("GET", "/api/keys")
    assert code == 200 and len(listed["keys"]) == 1
    row = listed["keys"][0]
    assert "key" not in row and "hash" not in row and key not in json.dumps(listed)   # shown once
    assert set(row) == {"id", "name", "last4", "scopes", "created", "expires", "last_used"}
    never = api.page("POST", "/api/keys", {"name": "CI", "scopes": [], "expires": "never"})[1]
    assert never["expires"] is None and never["scopes"] == []
    assert api.page("POST", f"/api/keys/{row['id']}/revoke", {}) == (200, {"revoked": row["id"]})
    assert api.page("POST", f"/api/keys/{row['id']}/revoke", {})[0] == 404
    assert [k["name"] for k in api.page("GET", "/api/keys")[1]["keys"]] == ["CI"]
    assert api.key("GET", "/api/v1/status", key)[0] == 401   # revoked


@pytest.mark.parametrize("body,error", [
    ({"name": "", "scopes": [], "expires": "90d"}, "Enter a name."),
    ({"name": "x", "scopes": ["admin"], "expires": "90d"}, "Choose what the key can change."),
    ({"name": "x", "scopes": "devices", "expires": "90d"}, "Choose what the key can change."),
    ({"name": "x", "scopes": [], "expires": "5y"}, "Choose when the key expires."),
])
def test_create_checks(api, body, error):
    assert api.page("POST", "/api/keys", body) == (400, {"error": error})


def test_at_most_50(api):
    for i in range(ctl.API_KEY_MAX):
        api.new_key(name=f"k{i}")
    assert api.page("POST", "/api/keys", {"name": "one more", "scopes": [], "expires": "30d"}) == (400, {"error": "Too many keys."})


def test_keys_only_from_the_page(api):
    key = api.new_key(["devices", "servers", "vpns", "settings"])
    # an API key can't reach the page's key routes, nor any key route under /api/v1/
    assert api.key("GET", "/api/keys", key)[0] == 403
    assert api.key("POST", "/api/keys", key, {"name": "x", "scopes": [], "expires": "30d"}, {"X-Satmux": "1"})[0] == 403
    for method, path in (("GET", "/api/v1/keys"), ("POST", "/api/v1/keys"), ("DELETE", "/api/v1/keys/x"),
                         ("GET", "/api/v1/state"), ("POST", "/api/v1/regions/nl/up")):
        assert api.key(method, path, key, {} if method == "POST" else None)[0] == 404
    assert len(api.page("GET", "/api/keys")[1]["keys"]) == 1
    # without the CSRF header the page refuses too
    assert api.raw("POST", "/api/keys", {"name": "x", "scopes": [], "expires": "30d"}, {"Remote-User": "admin"})[0] == 403


def test_only_the_hash_on_disk(api):
    key = api.new_key(["devices"])
    path = os.path.join(api.auth.dir, ctl.API_KEY_FILE)
    text = open(path).read()
    assert key not in text and key[4:] not in text
    assert hashlib.sha256(key.encode()).hexdigest() in text
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_expiry(api):
    clock = api.console.keys.clock
    key = api.new_key(expires="30d")
    assert api.key("GET", "/api/v1/status", key)[0] == 200
    clock.t += 30 * 86400 - 1
    assert api.key("GET", "/api/v1/status", key)[0] == 200
    clock.t += 1
    code, doc = api.key("GET", "/api/v1/status", key)
    assert code == 401 and doc == {"error": "Key not valid."}
    forever = api.new_key(expires="never")
    clock.t += 10 * 365 * 86400
    assert api.key("GET", "/api/v1/status", forever)[0] == 200


def test_bad_keys(api):
    api.new_key()
    for header in ("", "Bearer", "Bearer smx_", "Basic smx_" + "a" * 52, "Bearer smx_" + "a" * 52,
                   "Bearer " + "t0k3n-" + "a" * 40):
        code, doc = api.raw("GET", "/api/v1/devices", headers={"Authorization": header} if header else {})
        assert code == 401 and doc == {"error": "Key not valid."}


def test_login_header_refused(api):
    key = api.new_key(["devices"])
    for h in ({"Remote-User": "admin"}, {"Remote-User": ""}):
        assert api.key("GET", "/api/v1/devices", key, headers=h)[0] == 403
        assert api.key("POST", "/api/v1/devices", key, {"label": "Phone"}, h)[0] == 403
        assert api.key("POST", "/mcp", key, {"jsonrpc": "2.0", "id": 1, "method": "ping"}, h)[0] == 403
    assert api.auth.devices() == {}


def test_lockout(api):
    key = api.new_key()
    for _ in range(ctl.AUTOMATION_MAX_FAILS):
        assert api.key("GET", "/api/v1/status", "smx_" + "b" * 52)[0] == 401
    code, doc = api.key("GET", "/api/v1/status", key)
    assert code == 429 and doc == {"error": "Too many tries. Try again later."}
    assert api.key("POST", "/mcp", key, {"jsonrpc": "2.0", "id": 1, "method": "ping"})[0] == 429


def test_last_used_written_once_a_minute(api):
    clock = api.console.keys.clock
    key = api.new_key()
    path = os.path.join(api.auth.dir, ctl.API_KEY_FILE)
    on_disk = lambda: json.load(open(path))["keys"][0]["last_used"]  # noqa: E731
    t0 = int(clock.t)
    api.key("GET", "/api/v1/status", key)
    assert on_disk() == t0
    clock.t += 30
    api.key("GET", "/api/v1/devices", key)
    assert on_disk() == t0                                           # not written again yet
    assert api.page("GET", "/api/keys")[1]["keys"][0]["last_used"] == t0 + 30   # the page sees it
    clock.t += 31
    api.key("GET", "/api/v1/devices", key)
    assert on_disk() == t0 + 61


def test_view_only_can_look_but_not_change(api):
    key = api.new_key()
    for path in ("status", "devices", "servers", "vpns", "regions", "settings"):
        code, doc = api.key("GET", f"/api/v1/{path}", key)
        assert code == 200, (path, doc)
    st = api.key("GET", "/api/v1/status", key)[1]
    assert st["server_name"] == "home.example" and st["devices"] == {"total": 0, "connected": 0}
    api.auth.add_device("phone")
    for method, path, body in WRITES:
        code, doc = api.key(method, path, key, body)
        assert code == 403 and doc["error"].startswith("This key can’t change "), (method, path)
    assert list(api.auth.devices()) == ["phone"] and api.auth.open_pairings() == {} and api.auth.vpns() == []


WRITES = [
    ("POST", "/api/v1/devices", {"label": "Laptop"}),
    ("GET", "/api/v1/devices/phone/link", None),
    ("POST", "/api/v1/devices/phone/rename", {"label": "Phone"}),
    ("POST", "/api/v1/devices/phone/exit", {"exit": "home"}),
    ("DELETE", "/api/v1/devices/phone", None),
    ("POST", "/api/v1/servers/pair", {"label": "Cabin"}),
    ("POST", "/api/v1/pairing/abc/approve", {}),
    ("POST", "/api/v1/pairing/abc/decline", {}),
    ("POST", "/api/v1/servers/home.example/rename", {"label": "Home"}),
    ("DELETE", "/api/v1/servers/cabin.home.example", None),
    ("POST", "/api/v1/vpns", {"label": "Office", "conf": WG_CONF, "server": "home.example"}),
    ("POST", "/api/v1/vpns/x/rename", {"label": "y"}),
    ("POST", "/api/v1/vpns/x/server", {"server": "home.example"}),
    ("POST", "/api/v1/vpns/x/devices", {"devices": []}),
    ("POST", "/api/v1/vpns/x/on", {"on": False}),
    ("DELETE", "/api/v1/vpns/x", None),
    ("POST", "/api/v1/settings", {"SATMUX_MAX_RELAYS": "3"}),
]


@pytest.mark.parametrize("scope", sorted(ctl.API_SCOPES))
def test_each_scope_opens_only_its_own_calls(api, scope):
    key = api.new_key([scope])
    prefix = {"devices": "/api/v1/devices", "servers": ("/api/v1/servers", "/api/v1/pairing"),
              "vpns": "/api/v1/vpns", "settings": "/api/v1/settings"}[scope]
    for method, path, body in WRITES:
        code, doc = api.key(method, path, key, body)
        if path.startswith(prefix):
            assert code != 403, (method, path, doc)
        else:
            assert code == 403, (method, path, doc)


def test_devices_scope(api):
    key = api.new_key(["devices"])
    code, doc = api.key("POST", "/api/v1/devices", key, {"label": "Work Laptop", "kind": "mac"})
    assert code == 200 and doc["name"] == "work-laptop" and doc["label"] == "Work Laptop"
    assert doc["link"] == api.auth.profile("work-laptop")
    dkey = api.auth.devices()["work-laptop"]["key"]
    listed = api.key("GET", "/api/v1/devices", key)[1]["devices"]
    assert [d["name"] for d in listed] == ["work-laptop"] and dkey not in json.dumps(listed)
    assert api.key("GET", "/api/v1/devices/work-laptop/link", key)[1]["link"] == api.auth.profile("work-laptop")
    assert api.key("POST", "/api/v1/devices/work-laptop/rename", key, {"label": "Mac"})[1] == {"label": "Mac"}
    assert api.key("POST", "/api/v1/devices/work-laptop/exit", key, {"exit": "home"})[1] == {"default": "home"}
    assert api.key("POST", "/api/v1/devices/work-laptop/exit", key, {"exit": "mars"})[0] == 400
    assert api.key("DELETE", "/api/v1/devices/work-laptop", key)[0] == 200
    assert api.key("DELETE", "/api/v1/devices/work-laptop", key)[0] == 404
    assert api.auth.devices() == {}


def test_servers_scope(api):
    key = api.new_key(["servers"])
    code, p = api.key("POST", "/api/v1/servers/pair", key, {"label": "Cabin"})
    assert code == 200 and p["name"] == "cabin.home.example" and "--pair " in p["command"]
    rid = request_for(api.auth, p["code"], p["name"])
    servers = api.key("GET", "/api/v1/servers", key)[1]
    assert servers["pairing"] == [{"id": rid, "label": "Cabin", "name": "cabin.home.example", "addr": "127.0.0.1:1"}]
    assert api.key("POST", f"/api/v1/pairing/{rid}/approve", key, {})[1]["name"] == "cabin.home.example"
    assert api.key("POST", "/api/v1/servers/cabin.home.example/rename", key, {"label": "Lake"})[1] == {"label": "Lake"}
    code, doc = api.key("DELETE", "/api/v1/servers/home.example", key)
    assert code == 400 and "can't be removed" in doc["error"]
    assert api.key("DELETE", "/api/v1/servers/cabin.home.example", key)[1] == {"removed": "cabin.home.example"}
    p = api.key("POST", "/api/v1/servers/pair", key, {"label": "Barn"})[1]
    rid = request_for(api.auth, p["code"], p["name"])
    assert api.key("POST", f"/api/v1/pairing/{rid}/decline", key, {}) == (200, {"declined": rid})


def test_vpns_scope(api):
    api.auth.add_device("phone")
    key = api.new_key(["vpns"])
    code, doc = api.key("POST", "/api/v1/vpns", key, {"label": "Office", "conf": WG_CONF, "server": "home.example",
                                                      "devices": ["phone"]})
    assert code == 200, doc
    vid = doc["id"]
    assert api.key("POST", f"/api/v1/vpns/{vid}/on", key, {"on": False})[1]["on"] is False
    assert api.key("POST", f"/api/v1/vpns/{vid}/devices", key, {"devices": []})[1]["devices"] == []
    assert api.key("POST", f"/api/v1/vpns/{vid}/rename", key, {"label": "HQ"})[1]["label"] == "HQ"
    listed = api.key("GET", "/api/v1/vpns", key)[1]["vpns"]
    assert listed[0]["label"] == "HQ" and PRIV not in json.dumps(listed) and PSK not in json.dumps(listed)
    assert api.key("DELETE", f"/api/v1/vpns/{vid}", key)[0] == 200
    assert api.auth.vpns() == []


def test_settings_scope(api, monkeypatch):
    restarts = []
    monkeypatch.setattr(ctl.threading, "Timer", lambda *a, **k: type("T", (), {"start": lambda s: restarts.append(1)})())
    monkeypatch.setenv("VULTR_API_KEY", "")
    monkeypatch.setenv("SATMUX_MAX_RELAYS", "2")
    key = api.new_key(["settings"])
    secret = "vk-" + "q" * 30
    code, doc = api.key("POST", "/api/v1/settings", key, {"VULTR_API_KEY": secret, "SATMUX_MAX_RELAYS": "3"})
    assert code == 200 and sorted(doc["changed"]) == ["SATMUX_MAX_RELAYS", "VULTR_API_KEY"] and restarts
    view = api.key("GET", "/api/v1/settings", key)[1]
    assert view["VULTR_API_KEY"] == {"set": True} and view["SATMUX_MAX_RELAYS"] == {"value": "3"}
    assert secret not in json.dumps(view) and secret[-4:] not in json.dumps(view)
    assert api.key("POST", "/api/v1/settings", key, {"SATMUX_AUTOMATION_TOKEN": "x" * 40})[0] == 400


def test_no_secret_in_any_answer(api, monkeypatch):
    monkeypatch.setenv("CF_API_TOKEN", "cf-" + "z" * 36)
    other = api.new_key(name="Other")
    key = api.new_key(["devices", "servers", "vpns", "settings"])
    api.auth.add_device("phone")
    api.key("POST", "/api/v1/vpns", key, {"label": "Office", "conf": WG_CONF, "server": "home.example", "devices": ["phone"]})
    p = api.key("POST", "/api/v1/servers/pair", key, {"label": "Cabin"})[1]
    request_for(api.auth, p["code"], p["name"])
    api.seen.clear()
    for path in ("status", "devices", "servers", "vpns", "regions", "settings", "openapi.json", ""):
        assert api.key("GET", f"/api/v1/{path}", key)[0] == 200
    tools = api.key("POST", "/mcp", key, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})[1]["result"]["tools"]
    for t in tools:
        if t["name"].startswith(("list_", "get_")):
            api.key("POST", "/mcp", key, {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                          "params": {"name": t["name"], "arguments": {}}})
    secrets_ = [api.auth.devices()["phone"]["key"], PRIV, PSK, open(api.auth.signing_key).read().strip().splitlines()[1],
                os.environ["CF_API_TOKEN"], os.environ["CF_API_TOKEN"][-4:], other, key, p["code"]]
    secrets_ += [k["hash"] for k in api.console.keys._load()]
    for method, path, text in api.seen:
        for s in secrets_:
            assert s not in text, (method, path)


def test_logged_without_the_key(api, caplog):
    key = api.new_key(name="Assistant")
    with caplog.at_level(logging.INFO, logger="satmuxctl"):
        api.key("GET", "/api/v1/devices", key)
        api.key("GET", "/api/v1/devices", "smx_" + "c" * 52)
    assert 'API key "Assistant": GET /api/v1/devices -> 200 from 127.0.0.1' in caplog.text
    assert "-> 401" in caplog.text and key not in caplog.text and key[4:20] not in caplog.text


def test_reference_and_openapi(api):
    code, doc = api.raw("GET", "/api/v1/openapi.json")
    assert code == 200 and doc["openapi"] == "3.1.0"
    assert doc["components"]["securitySchemes"]["apiKey"]["scheme"] == "bearer"
    assert set(doc["paths"]) >= {"/status", "/devices", "/devices/{device}/link", "/servers/pair", "/vpns", "/settings"}
    assert doc["paths"]["/devices"]["post"]["x-satmux-scope"] == "devices"
    req = urllib.request.Request(api.url + "/api/v1/")
    with urllib.request.urlopen(req, timeout=10) as r:
        html, csp = r.read().decode(), r.headers["Content-Security-Policy"]
    assert "<title>Satmux API</title>" in html and "/api/v1/devices" in html and "add_device" in html
    assert " style=" not in html and "<script" not in html and "__NONCE__" not in html
    assert "script-src" not in csp and "unsafe-inline" not in csp


def test_off_before_setup(tmp_path):
    srv = ctl.serve_health(0, "", ctl.State(), 300, ctl.SetupConsole("Remote-User", ["CF_API_TOKEN"]))
    try:
        url = f"http://127.0.0.1:{srv.server_port}"
        for path in ("/api/v1/status", "/api/v1/", "/mcp"):
            req = urllib.request.Request(url + path, headers={"Authorization": "Bearer smx_" + "a" * 52})
            with pytest.raises(urllib.error.HTTPError) as e:
                urllib.request.urlopen(req, timeout=10)
            assert e.value.code == 404
    finally:
        srv.shutdown()


def test_automation_token_still_works(auth):
    token = "t0k3n-" + "a" * 40
    srv = ctl.serve_health(0, "home.example", ctl.State(), 300, ctl.Console(auth, None, automation_token=token))
    try:
        a = Api(f"http://127.0.0.1:{srv.server_port}", auth, None)
        assert a.raw("GET", "/api/automation/state", headers={"Authorization": f"Bearer {token}"})[0] == 200
        assert a.raw("GET", "/api/v1/status", headers={"Authorization": f"Bearer {token}"})[0] == 401
    finally:
        srv.shutdown()
