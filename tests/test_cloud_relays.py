"""satmuxctl cloud relays against a fake Vultr API and the fake Cloudflare (no network)."""

import base64
import json
import os
import subprocess
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import yaml

import satmuxctl as ctl
from test_satmuxctl import TOKEN, FakeCloudflare

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VULTR_TOKEN = "vultr-test-not-real"


class FakeVultr:
    def __init__(self):
        self.instances = {}
        self.firewalls = {}
        self.calls = []
        self.next = 1
        self.ip_after_polls = 2   # main_ip stays 0.0.0.0 for this many GETs
        self.max_user_data = None  # refuse larger user_data with HTTP 400
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def _reply(self, code, doc=None):
                body = json.dumps(doc).encode() if doc is not None else b""
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _handle(self):
                url = urllib.parse.urlsplit(self.path)
                q = dict(urllib.parse.parse_qsl(url.query))
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n)) if n else None
                parts = url.path.removeprefix("/v2").strip("/").split("/")
                fake.calls.append((self.command, "/".join(parts), body))
                if self.headers.get("Authorization") != f"Bearer {VULTR_TOKEN}":
                    return self._reply(401, {"error": "Invalid API token."})
                if parts == ["os"]:
                    return self._reply(200, {"os": [{"id": 2136, "name": "Debian 12 x64 (bookworm)"},
                                                    {"id": 2625, "name": "Debian 13 x64 (trixie)"}]})
                if parts == ["firewalls"] and self.command == "GET":
                    return self._reply(200, {"firewall_groups": [{"id": k, "description": v["description"]}
                                                                 for k, v in fake.firewalls.items()]})
                if parts == ["firewalls"] and self.command == "POST":
                    fid = f"fw{len(fake.firewalls) + 1}"
                    fake.firewalls[fid] = {"description": body["description"], "rules": []}
                    return self._reply(201, {"firewall_group": {"id": fid}})
                if len(parts) == 3 and parts[0] == "firewalls" and parts[2] == "rules" and self.command == "GET":
                    return self._reply(200, {"firewall_rules": fake.firewalls[parts[1]]["rules"]})
                if len(parts) == 3 and parts[0] == "firewalls" and parts[2] == "rules":
                    fake.firewalls[parts[1]]["rules"].append(body)
                    return self._reply(201, {"firewall_rule": {"id": 1}})
                if parts == ["instances"] and self.command == "GET":
                    tag = q.get("tag")
                    return self._reply(200, {"instances": [i for i in fake.instances.values()
                                                           if tag is None or tag in i["tags"]]})
                if parts == ["instances"] and self.command == "POST":
                    if fake.max_user_data and len(body.get("user_data", "")) > fake.max_user_data:
                        return self._reply(400, {"error": "user_data is too large"})
                    iid = f"i-{fake.next}"
                    fake.next += 1
                    fake.instances[iid] = dict(body, id=iid, main_ip="0.0.0.0", status="pending", polls=0)
                    return self._reply(202, {"instance": fake.instances[iid]})
                if len(parts) == 2 and parts[0] == "instances":
                    inst = fake.instances.get(parts[1])
                    if inst is None:
                        return self._reply(404, {"error": "not found"})
                    if self.command == "GET":
                        inst["polls"] += 1
                        if inst["polls"] >= fake.ip_after_polls:
                            inst["main_ip"], inst["status"] = f"8.8.4.{int(parts[1][2:])}", "active"
                        return self._reply(200, {"instance": inst})
                    if self.command == "PATCH":
                        inst.update(body)
                        return self._reply(202, {"instance": inst})
                    if self.command == "DELETE":
                        del fake.instances[parts[1]]
                        return self._reply(204)
                self._reply(404, {"error": "no route"})

            do_GET = do_POST = do_PATCH = do_DELETE = _handle

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}/v2"

    def creates(self):
        return [c for c in self.calls if c[0] == "POST" and c[1] == "instances"]


BUNDLE = json.dumps({"name": "nl.relay.example.com", "pin": "ab" * 32, "cert": "CERT\n", "key": "KEY\n",
                     "keyring": "laptop " + "11" * 32 + "\nphone " + "22" * 32 + "\n"})


class Clock:
    def __init__(self, t=1_800_000_000):
        self.t = t

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


@pytest.fixture
def env():
    vultr, cf = FakeVultr(), FakeCloudflare()
    clock = Clock()
    dns = ctl.Cloudflare(TOKEN, "example.com", "relay.example.com", api=cf.url)
    seen = []

    def userdata(region):
        seen.append(region)
        return f"#cloud-config\n# {region}\n"
    cloud = ctl.CloudRelays(ctl.Vultr(VULTR_TOKEN, vultr.url), dns, {"nl": BUNDLE, "sg": BUNDLE}, ROOT,
                            max_relays=2, max_hours=48, userdata=userdata, clock=clock, sleep=clock.sleep)
    yield cloud, vultr, cf, clock, seen
    vultr.server.shutdown()
    cf.server.shutdown()


def test_up_creates_a_locked_down_vm_and_its_dns_name(env):
    cloud, vultr, cf, clock, seen = env
    start = clock.t
    out = cloud.up("nl", hours=12)
    assert out["name"] == "nl.relay.example.com" and out["ip"] == "8.8.4.1"
    assert out["expires"] == start + 12 * 3600
    (create,) = vultr.creates()
    body = create[2]
    assert body["region"] == "ams" and body["plan"] == "vc2-1c-1gb" and body["os_id"] == 2625
    assert body["enable_ipv6"] is False and body["backups"] == "disabled"
    assert set(body["tags"]) >= {"satmux", "satmux-region-nl"} and any(t.startswith("satmux-expires-") for t in body["tags"])
    assert base64.b64decode(body["user_data"]).decode() == "#cloud-config\n# nl\n"
    (fw,) = vultr.firewalls.values()
    assert body["firewall_group_id"] in vultr.firewalls
    assert sorted(r["port"] for r in fw["rules"]) == ["443", "8444", "993"]
    assert all(r["protocol"] == "tcp" and r["ip_type"] == "v4" for r in fw["rules"])
    recs = [r for r in cf.records.values() if r["name"] == "nl.relay.example.com"]
    assert [(r["content"], r["proxied"]) for r in recs] == [("8.8.4.1", False)]


def test_an_existing_firewall_group_gets_new_ports(env):
    cloud, vultr, cf, clock, seen = env
    vultr.firewalls["fw9"] = {"description": "satmux", "rules": [
        {"protocol": "tcp", "port": p, "ip_type": "v4"} for p in ("443", "8444")]}   # made by an older release
    assert cloud.vultr.firewall_group() == "fw9"
    assert sorted(r["port"] for r in vultr.firewalls["fw9"]["rules"]) == ["443", "8444", "993"]
    cloud.vultr.firewall_group()
    assert len(vultr.firewalls["fw9"]["rules"]) == 3, "nothing added twice"


def test_up_again_extends_instead_of_a_second_vm(env):
    cloud, vultr, cf, clock, seen = env
    first = cloud.up("nl", hours=2)
    clock.t += 3600
    again = cloud.up("nl", hours=10)
    assert len(vultr.creates()) == 1 and again["id"] == first["id"] and again["expires"] > first["expires"]
    assert f"satmux-expires-{again['expires']}" in vultr.instances[first["id"]]["tags"]
    assert len(vultr.firewalls) == 1


def test_limits(env):
    cloud, vultr, cf, clock, seen = env
    for bad, why in (("xx", "unknown region"), ("nl; rm", "unknown region"), ("de", "no bundle")):
        with pytest.raises(ctl.CloudError, match=why):
            cloud.up(bad)
    with pytest.raises(ctl.CloudError, match="hours"):
        cloud.up("nl", hours=100)
    assert vultr.creates() == []
    cloud.max_relays = 1
    cloud.up("nl")
    with pytest.raises(ctl.CloudError, match="limit 1"):
        cloud.up("sg")
    assert len(vultr.creates()) == 1


def test_down_destroys_and_drops_the_name(env):
    cloud, vultr, cf, clock, seen = env
    cloud.up("nl")
    assert cloud.down("nl") is True
    assert vultr.instances == {} and not any(r["name"] == "nl.relay.example.com" for r in cf.records.values())
    assert cloud.down("nl") is False


def test_reaper_destroys_only_expired_satmux_relays(env):
    cloud, vultr, cf, clock, seen = env
    cloud.up("nl", hours=1)
    cloud.up("sg", hours=10)
    vultr.instances["other"] = {"id": "other", "tags": ["web"], "main_ip": "8.8.8.8"}   # not ours
    clock.t += 2 * 3600
    assert cloud.reap() == ["nl"]
    assert set(vultr.instances) == {"i-2", "other"}
    assert [s["region"] for s in cloud.status()] == ["sg"]
    vultr.instances["i-2"]["tags"] = ["satmux", "satmux-region-sg"]                      # lost its expiry
    assert cloud.reap() == ["sg"] and set(vultr.instances) == {"other"}


def test_bad_token_is_reported_without_it(env):
    cloud, vultr, cf, clock, seen = env
    cloud.vultr = ctl.Vultr("wrong-key", vultr.url)
    with pytest.raises(ctl.CloudError) as e:
        cloud.up("nl")
    assert "401" in str(e.value) and "wrong-key" not in str(e.value)


def test_real_userdata_is_a_cloud_relay_with_the_bundle(env):
    cloud, vultr, cf, clock, seen = env
    cloud.userdata = cloud._userdata
    doc = yaml.safe_load(cloud.userdata("nl"))
    paths = {f["path"]: f for f in doc["write_files"]}
    assert json.loads(base64.b64decode(paths["/opt/satmux-release/bundle.json"]["content"])) == json.loads(BUNDLE)
    assert paths["/opt/satmux-release/bundle.json"]["permissions"] == "0600"
    (cmd,) = doc["runcmd"]
    for part in ("--host nl.relay.example.com", "--keys laptop,phone", "--bundle /opt/satmux-release/bundle.json",
                 "--public-port 8444", "--alt-port 993 --alt-port 443", "--redirect-port 443 --redirect-port 993"):
        assert part in cmd


def release_with_rust(tmp_path):
    import shutil
    rel = tmp_path / "release"
    for f in ("satmux.py", "VERSION", "deploy/ground-relay.sh", "deploy/satmux.service", "deploy/relay-vm.sh",
              "deploy/relay-start"):
        (rel / f).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(os.path.join(ROOT, f), rel / f)
    (rel / "satmux-relay").write_bytes(os.urandom(300_000))
    return str(rel)


def release_members(userdata):
    import io
    import tarfile
    doc = yaml.safe_load(userdata)
    tar = base64.b64decode(next(f for f in doc["write_files"] if f["path"].endswith("release.tar.gz"))["content"])
    return tarfile.open(fileobj=io.BytesIO(tar)).getnames()


def test_region_vms_get_the_rust_relay(env, tmp_path):
    cloud, vultr, cf, clock, seen = env
    cloud.release_dir, cloud.userdata = release_with_rust(tmp_path), cloud._userdata
    cloud.up("nl", hours=2)
    (create,) = vultr.creates()
    assert "satmux/satmux-relay" in release_members(base64.b64decode(create[2]["user_data"]).decode())


def test_too_large_for_vultr_falls_back_to_satmux_py(env, tmp_path, caplog):
    cloud, vultr, cf, clock, seen = env
    cloud.release_dir, cloud.userdata = release_with_rust(tmp_path), cloud._userdata
    vultr.max_user_data = 200_000
    cloud.up("nl", hours=2)
    first, second = vultr.creates()
    assert "satmux/satmux-relay" not in release_members(base64.b64decode(second[2]["user_data"]).decode())
    assert len(vultr.instances) == 1 and "using satmux.py" in caplog.text


def test_region_bundle_command(tmp_path):
    import satmux
    state = str(tmp_path / "state")
    py = [sys.executable, os.path.join(ROOT, "satmux.py")]
    subprocess.run(py + ["keygen", "--state-dir", state, "--name", "phone", "--host", "relay.example.com"],
                   check=True, capture_output=True)
    run = subprocess.run(py + ["region-bundle", "--state-dir", state, "--relay-name", "NL.relay.example.com"],
                         check=True, capture_output=True, text=True)
    b = json.loads(run.stdout)
    master = bytes.fromhex(open(os.path.join(state, "devices.txt")).read().split()[1])
    assert b["name"] == "nl.relay.example.com"
    assert b["keyring"] == f"phone {satmux.relay_key(master, 'nl.relay.example.com').hex()}\n"
    assert master.hex() not in run.stdout
    assert b["pin"] == satmux.cert_pin_from_pem(os.path.join(state, "regions", "nl.relay.example.com", "cert.pem")).hex()
    again = json.loads(subprocess.run(py + ["region-bundle", "--state-dir", state, "--relay-name", "nl.relay.example.com"],
                                      check=True, capture_output=True, text=True).stdout)
    assert again["pin"] == b["pin"], "the region's certificate (and pin) is made once"
    home_pin = satmux.cert_pin_from_pem(os.path.join(state, "cert.pem")).hex()
    assert b["pin"] != home_pin
