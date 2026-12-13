"""satmuxctl's internal page: only behind the login proxy (user header), CSRF header on changes."""
import json
import os
import urllib.error
import urllib.request

import pytest

import satmuxctl as ctl
from test_authority import home  # noqa: F401  (fixture: authority + a real relay)


@pytest.fixture
def console(home, monkeypatch):  # noqa: F811
    auth, relay = home
    monkeypatch.setattr(ctl, "qr_svg", lambda text: "<svg data-len='%d'></svg>" % len(text))
    srv = ctl.serve_health(0, "home.example", ctl.State(), 300, ctl.Console(auth, None))
    yield f"http://127.0.0.1:{srv.server_port}", auth, relay
    srv.shutdown()


def call(url, path, body=None, user="admin", csrf=True):
    headers = {}
    if user:
        headers["Remote-User"] = user
    if csrf:
        headers["X-Satmux"] = "1"
    data = json.dumps(body).encode() if body is not None else None
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url + path, data=data, headers=headers, method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), dict(e.headers)


def test_only_through_the_login(console):
    url, auth, relay = console
    for path in ("/", "/api/state"):
        assert call(url, path, user=None)[0] == 403
    assert call(url, "/api/devices", {"name": "x"}, user=None)[0] == 403
    assert auth.devices() == {}
    assert call(url, "/healthz", user=None)[0] in (200, 503)            # health stays open for probes


def test_page_has_a_strict_csp(console):
    url, auth, relay = console
    code, body, headers = call(url, "/")
    assert code == 200 and "<title>Satmux</title>" in body
    assert " style=" not in body, "no inline style attributes: the CSP blocks them"
    csp = headers["Content-Security-Policy"]
    nonce = csp.split("'nonce-")[1].split("'")[0]
    assert f'nonce="{nonce}"' in body and "__NONCE__" not in body and "unsafe-inline" not in csp
    assert headers["X-Frame-Options"] == "DENY"


def test_changes_need_the_csrf_header(console):
    url, auth, relay = console
    assert call(url, "/api/devices", {"name": "phone"}, csrf=False)[0] == 403
    assert auth.devices() == {}


def test_add_show_remove_device(console):
    url, auth, relay = console
    code, body, _ = call(url, "/api/devices", {"name": "phone"})
    assert code == 200 and "pushed 1 device key(s)" in json.loads(body)["push"]
    state = json.loads(call(url, "/api/state")[1])
    assert [d["name"] for d in state["devices"]] == ["phone"] and state["home"]["error"] is None
    assert [r["name"] for r in state["regions"]] == ["nl.home.example", "sg.home.example"] and state["cloud"] is False
    code, body, _ = call(url, "/api/devices/phone/profile")
    prof = json.loads(body)
    assert code == 200 and prof["uri"].startswith("satmux://") and prof["svg"].startswith("<svg")
    assert call(url, "/api/devices", {"name": "bad name"})[0] == 400
    assert call(url, "/api/regions/nl/up", {"hours": 2})[0] == 404     # no cloud configured
    assert call(url, "/api/devices/phone/remove", {})[0] == 200
    assert auth.devices() == {}
    assert call(url, "/api/devices/phone/remove", {})[0] == 404


def test_push_failures_show_on_the_page(console):
    url, auth, relay = console
    auth.home_addr = "127.0.0.1:1"
    call(url, "/api/devices", {"name": "phone"})
    state = json.loads(call(url, "/api/state")[1])
    assert "127.0.0.1:1" in state["home"]["error"]
    assert os.path.exists(os.path.join(auth.dir, "devices.json"))


def test_device_type_is_kept_for_the_page(console):
    url, auth, relay = console
    assert call(url, "/api/devices", {"name": "laptop", "kind": "windows"})[0] == 200
    assert call(url, "/api/devices", {"name": "old", "kind": "toaster"})[0] == 200    # unknown: left out
    kinds = {d["name"]: d["kind"] for d in json.loads(call(url, "/api/state")[1])["devices"]}
    assert kinds == {"laptop": "windows", "old": ""}
