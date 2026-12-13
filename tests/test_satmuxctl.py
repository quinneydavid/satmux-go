"""satmuxctl's DNS logic against a fake Cloudflare API and fake IP-echo servers (no network)."""

import json
import threading
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import satmuxctl as ctl

TOKEN = "test-token-not-real"


class FakeCloudflare:
    def __init__(self):
        self.records = {}   # id -> record
        self.calls = []
        self.next_id = 1
        self.fail_next = None
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def _reply(self, code, doc):
                body = json.dumps(doc).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _handle(self):
                url = urllib.parse.urlsplit(self.path)
                q = dict(urllib.parse.parse_qsl(url.query))
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n)) if n else None
                fake.calls.append((self.command, url.path, body))
                if self.headers.get("Authorization") != f"Bearer {TOKEN}":
                    return self._reply(403, {"success": False, "errors": [{"code": 9109, "message": "Invalid access token"}]})
                if fake.fail_next:
                    code, fake.fail_next = fake.fail_next, None
                    return self._reply(code, {"success": False, "errors": [{"code": 1000, "message": "boom"}]})
                parts = url.path.removeprefix("/client/v4").strip("/").split("/")
                if parts == ["zones"]:
                    zones = [{"id": "z1", "name": "example.com"}] if q.get("name") == "example.com" else []
                    return self._reply(200, {"success": True, "result": zones})
                if parts[:3] == ["zones", "z1", "dns_records"]:
                    if len(parts) == 3 and self.command == "GET":
                        res = [r for r in fake.records.values()
                               if r["type"] == q.get("type") and r["name"] == q.get("name")]
                        return self._reply(200, {"success": True, "result": res})
                    if len(parts) == 3 and self.command == "POST":
                        rid = f"r{fake.next_id}"
                        fake.next_id += 1
                        fake.records[rid] = dict(body, id=rid)
                        return self._reply(200, {"success": True, "result": fake.records[rid]})
                    rid = parts[3]
                    if rid not in fake.records:
                        return self._reply(404, {"success": False, "errors": [{"code": 81044, "message": "not found"}]})
                    if self.command == "PATCH":
                        fake.records[rid].update(body)
                        return self._reply(200, {"success": True, "result": fake.records[rid]})
                    if self.command == "DELETE":
                        del fake.records[rid]
                        return self._reply(200, {"success": True, "result": {"id": rid}})
                self._reply(404, {"success": False, "errors": []})

            do_GET = do_POST = do_PATCH = do_DELETE = _handle

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}/client/v4"

    def add(self, name, content, **kw):
        rid = f"r{self.next_id}"
        self.next_id += 1
        self.records[rid] = {"id": rid, "type": "A", "name": name, "content": content,
                             "ttl": kw.get("ttl", 60), "proxied": kw.get("proxied", False)}
        return rid

    def writes(self):
        return [c for c in self.calls if c[0] != "GET"]


class Echo:
    """An IP-echo server: answers its current text."""

    def __init__(self, text):
        self.text = text
        echo = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                body = echo.text.encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}/cdn-cgi/trace"


@pytest.fixture
def cf():
    fake = FakeCloudflare()
    yield fake
    fake.server.shutdown()


def client(fake, base="relay.example.com"):
    return ctl.Cloudflare(TOKEN, "example.com", base, ttl=60, api=fake.url)


def test_public_ipv4_parsing():
    assert ctl.public_ipv4("fl=1\nh=1.1.1.1\nip=8.8.8.7\nts=1\n") == "8.8.8.7"
    assert ctl.public_ipv4("9.9.9.2\n") == "9.9.9.2"
    for bad in ("ip=10.0.0.5", "ip=192.168.1.1", "ip=2001:db8::1", "ip=100.64.1.1", "hello"):
        with pytest.raises(ctl.DNSError):
            ctl.public_ipv4(bad)


def test_creates_then_leaves_alone_then_moves(cf):
    c = client(cf)
    assert c.ensure("relay.example.com", "8.8.8.7") == "created"
    (rec,) = cf.records.values()
    assert rec["proxied"] is False and rec["ttl"] == 60 and rec["comment"] == ctl.MANAGED_COMMENT
    assert c.ensure("relay.example.com", "8.8.8.7") == "unchanged"
    n = len(cf.writes())
    assert c.ensure("Relay.Example.com.", "8.8.8.9") == "updated"
    assert len(cf.writes()) == n + 1
    (rec,) = cf.records.values()
    assert rec["content"] == "8.8.8.9"


def test_fixes_a_proxied_record_and_removes_round_robin_extras(cf):
    cf.add("relay.example.com", "8.8.8.7", proxied=True)
    cf.add("relay.example.com", "9.9.9.1")
    assert client(cf).ensure("relay.example.com", "8.8.8.7") == "updated"
    (rec,) = cf.records.values()
    assert rec["content"] == "8.8.8.7" and rec["proxied"] is False


def test_cloud_relay_names_and_removal(cf):
    c = client(cf)
    assert c.ensure("sg1.relay.example.com", "192.0.2.10") == "created"
    assert c.ensure("relay.example.com", "8.8.8.7") == "created"
    assert c.remove("sg1.relay.example.com") == 1
    assert [r["name"] for r in cf.records.values()] == ["relay.example.com"]
    assert c.remove("sg1.relay.example.com") == 0


@pytest.mark.parametrize("name", ["example.com", "auth.example.com", "notrelay.example.com",
                                  "relay.example.com.evil.net", "relay.other.org", "bad_name.relay.example.com"])
def test_refuses_names_outside_its_fence(cf, name):
    other = cf.add("auth.example.com", "192.0.2.99")
    with pytest.raises(ctl.DNSError):
        client(cf).ensure(name, "8.8.8.7")
    with pytest.raises(ctl.DNSError):
        client(cf).remove(name)
    assert cf.writes() == [] and other in cf.records


def test_base_must_be_inside_the_zone():
    for base in ("example.com", "relay.other.org"):
        with pytest.raises(ctl.DNSError):
            ctl.Cloudflare(TOKEN, "example.com", base)
    with pytest.raises(ctl.DNSError):
        ctl.Cloudflare("", "example.com", "relay.example.com")


def test_api_errors_and_bad_token_are_reported_without_the_token(cf):
    with pytest.raises(ctl.DNSError) as e:
        ctl.Cloudflare("wrong-token", "example.com", "relay.example.com", api=cf.url).ensure(
            "relay.example.com", "8.8.8.7")
    assert "403" in str(e.value) and "wrong-token" not in str(e.value)
    with pytest.raises(ctl.DNSError, match="not found"):
        ctl.Cloudflare(TOKEN, "example.org", "relay.example.org", api=cf.url).zone_id()


def test_ip_sources_must_agree(cf):
    a, b = Echo("ip=8.8.8.7\n"), Echo("8.8.8.7\n")
    try:
        assert ctl.detect_ip([a.url, b.url]) == "8.8.8.7"
        b.text = "ip=8.8.8.8\n"
        with pytest.raises(ctl.DNSError, match="disagree"):
            ctl.detect_ip([a.url, b.url])
        b.text = "ip=192.0.2.3\n"
        with pytest.raises(ctl.DNSError):
            ctl.detect_ip([a.url, b.url])
    finally:
        a.server.shutdown()
        b.server.shutdown()


def test_sync_loop_state_and_health(cf):
    echo = Echo("ip=8.8.8.7\n")
    state = ctl.State()
    c = client(cf)
    try:
        srv = ctl.serve_health(0, c.base, state, 300)
        port = srv.server_port

        def get(path):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as r:
                    return r.status, r.read().decode()
            except urllib.error.HTTPError as e:
                return e.code, e.read().decode()

        assert get("/healthz")[0] == 503                       # nothing synced yet
        assert ctl.sync_once(c, c.base, [echo.url], state) == "created"
        assert ctl.sync_once(c, c.base, [echo.url], state) == "unchanged"
        echo.text = "ip=8.8.8.20\n"
        assert ctl.sync_once(c, c.base, [echo.url], state) == "updated"
        cf.fail_next = 500
        assert ctl.sync_once(c, c.base, [echo.url], state) == "failed"
        code, body = get("/healthz")
        assert code == 200 and body.startswith("ok ")
        status = json.loads(get("/status")[1])
        assert status["ip"] == "8.8.8.20" and status["changes"] == 2
        assert status["failures"] == 1 and "boom" in status["last_error"]
        assert TOKEN not in json.dumps(status)
        srv.shutdown()
    finally:
        echo.server.shutdown()


def test_ddns_once_command(cf, monkeypatch):
    echo = Echo("ip=8.8.8.7\n")
    try:
        monkeypatch.setenv("CF_API_TOKEN", TOKEN)
        monkeypatch.setenv("SATMUX_DNS_ZONE", "example.com")
        monkeypatch.setenv("SATMUX_DNS_NAME", "relay.example.com")
        monkeypatch.setenv("SATMUX_CF_API", cf.url)
        monkeypatch.setenv("SATMUX_IP_URLS", echo.url)
        assert ctl.main(["ddns", "--once"]) == 0
        assert [r["content"] for r in cf.records.values()] == ["8.8.8.7"]
        monkeypatch.setenv("SATMUX_DNS_NAME", "relay.other.org")
        with pytest.raises(SystemExit):
            ctl.main(["ddns", "--once"])
    finally:
        echo.server.shutdown()
